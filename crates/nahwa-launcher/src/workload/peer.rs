//! One operator-scoped authorization stream. No prompts, session secrets or
//! data-plane RPCs are accepted here. The Front owns both its signing key
//! and the X25519 private key paired with the requested channel.
use super::*;
use actr_protocol::{app_profile::jcs, signed_json};
use ring::{agreement, rand::SystemRandom};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

const MAX_INPUT: u64 = 512;
const MAX_OUTPUT: usize = 128 * 1024;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) struct Connection {
    socket: BufReader<UnixStream>,
    key: [u8; 32],
    closed: bool,
}

fn parse<const N: usize>(line: &[u8], op: &str, name: &str) -> Result<[u8; N]> {
    ensure!(
        line.len() <= MAX_INPUT as usize && line.last() == Some(&b'\n'),
        "invalid control frame"
    );
    let msg = signed_json::parse(line)?;
    ensure!(
        msg.as_object().is_some_and(|v| v.len() == 2) && msg["op"] == op,
        "unexpected peer operation"
    );
    hex_bytes(msg[name].as_str().context("missing control field")?)
}

async fn receive<const N: usize>(
    socket: &mut BufReader<UnixStream>,
    op: &str,
    name: &str,
) -> Result<[u8; N]> {
    let mut line = Vec::new();
    timeout(
        CLIENT_TIMEOUT,
        (&mut *socket).take(MAX_INPUT).read_until(b'\n', &mut line),
    )
    .await??;
    ensure!(socket.buffer().is_empty(), "pipelined control messages");
    parse(&line, op, name)
}

fn validate_dh(key: [u8; 32]) -> Result<()> {
    // Canonical RFC 7748 public keys only. Reject field aliases and points
    // producing an all-zero result before reserving a verifier challenge.
    let mut prime = [0xffu8; 32];
    prime[0] = 0xed;
    prime[31] = 0x7f;
    ensure!(
        key.iter().rev().cmp(prime.iter().rev()).is_lt(),
        "noncanonical agreement key"
    );
    let ephemeral =
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
            .map_err(|_| anyhow::anyhow!("agreement unavailable"))?;
    let public = agreement::UnparsedPublicKey::new(&agreement::X25519, key);
    agreement::agree_ephemeral(ephemeral, &public, |_| ())
        .map_err(|_| anyhow::anyhow!("invalid agreement key"))
}

impl Connection {
    pub(super) async fn open(socket: UnixStream) -> Result<Self> {
        let mut socket = BufReader::with_capacity(MAX_INPUT as usize + 1, socket);
        let key = receive(&mut socket, "open", "peer_dh").await?;
        validate_dh(key)?;
        Ok(Self {
            socket,
            key,
            closed: false,
        })
    }
    pub(super) fn key(&self) -> [u8; 32] {
        self.key
    }

    /// Between challenges the peer must stay connected and silent. Either
    /// EOF or an unsolicited byte (including a local RPC) closes this session.
    pub(super) fn active(&mut self) -> bool {
        // Latch the failure even when the probe consumed exactly one byte.
        if !self.closed {
            self.closed = !self.socket.buffer().is_empty()
                || !matches!(self.socket.get_ref().try_read(&mut [0;1]),
                    Err(error) if error.kind()==std::io::ErrorKind::WouldBlock);
        }
        !self.closed
    }

    async fn send(&mut self, value: Value) -> Result<()> {
        let mut data = jcs(&value).into_bytes();
        ensure!(data.len() < MAX_OUTPUT, "oversize authorization frame");
        data.push(b'\n');
        timeout(CLIENT_TIMEOUT, self.socket.get_mut().write_all(&data)).await??;
        Ok(())
    }

    fn envelope(&self, auth: &Auth<'_>, parent: &Grant, op: &str) -> Value {
        json!({
            "op":op,"deployment":auth.boot.deployment,
            "deployment_signature":hex::encode(auth.boot.deployment_signature),
            "launch":auth.launch,"registration":auth.registry,"parent":parent
        })
    }

    pub(super) async fn proof(
        &mut self,
        auth: &Auth<'_>,
        parent: &Grant,
        previous: Option<&Grant>,
    ) -> Result<assessment::PeerProof> {
        ensure!(
            self.active()
                && self.key != auth.launch.guest_dh
                && auth.boot.peer.is_none()
                && auth.boot.spec.front_mode == "external"
                && previous.is_none_or(|g| g.challenge.peer_dh == Some(self.key)),
            "invalid external session"
        );
        let input = auth.inputs()?;
        let issued = input.issue(Some(self.key)).await?;
        let mut frame = self.envelope(auth, parent, "challenge");
        frame["challenge"] = json!(issued.challenge);
        frame["signature"] = json!(issued.signature);
        frame["previous"] = json!(previous.map(|g| hex::encode(g.claims.id)));
        self.send(frame).await?;
        let signature = receive(&mut self.socket, "proof", "signature").await?;
        ensure!(self.active(), "peer disconnected");
        input.peer_proof(issued, self.key, signature)
    }

    pub(super) async fn publish(
        &mut self,
        auth: &Auth<'_>,
        parent: &Grant,
        grant: &Grant,
    ) -> Result<()> {
        ensure!(
            self.active()
                && grant.challenge.peer_dh == Some(self.key)
                && grant.assessment.admission == Some(parent.claims.id),
            "peer changed"
        );
        let mut frame = self.envelope(auth, parent, "grant");
        frame["grant"] = json!(grant);
        self.send(frame).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_single_expected_field_is_permitted() {
        let key = hex::encode([7; 32]);
        let line = format!(r#"{{"op":"open","peer_dh":"{key}"}}"#) + "\n";
        assert_eq!(
            parse::<32>(line.as_bytes(), "open", "peer_dh").unwrap(),
            [7; 32]
        );
        for bad in [
            line.replace("open", "rpc"),
            line.replace("open", "proof"),
            line.replace("}", r#","caller":"user"}"#),
            line.replace("}", r#","op":"open"}"#),
            line.trim().to_owned(),
            " ".repeat(600) + &line,
        ] {
            assert!(parse::<32>(bad.as_bytes(), "open", "peer_dh").is_err());
        }
    }

    #[test]
    fn rejects_weak_and_aliased_agreement_keys() {
        let mut one = [0; 32];
        one[0] = 1;
        for bad in [[0; 32], [0xff; 32], one] {
            assert!(validate_dh(bad).is_err());
        }
        assert!(validate_dh([9; 32]).is_ok());
    }

    #[tokio::test]
    async fn disconnect_or_plaintext_never_selects_rpc() {
        for inject in [false, true] {
            let (server, mut peer) = UnixStream::pair().unwrap();
            let open = json!({"op":"open","peer_dh":hex::encode([7;32])});
            peer.write_all(format!("{open}\n").as_bytes())
                .await
                .unwrap();
            let mut c = Connection::open(server).await.unwrap();
            assert!(c.active());
            if inject {
                peer.write_all(b"x").await.unwrap();
            } else {
                peer.shutdown().await.unwrap();
            }
            timeout(Duration::from_secs(1), c.socket.get_ref().readable())
                .await
                .unwrap()
                .unwrap();
            assert!(!c.active());
            assert!(!c.active());
        }
    }
}
