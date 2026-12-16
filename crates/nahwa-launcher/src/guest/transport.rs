use super::*;
use actr_protocol::verifier::now_ms;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    net::{
        self, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SocketAddrUnix, SocketFlags, SocketType, UCred, sockopt,
    },
    process::{PidfdFlags, pidfd_open},
};
use std::{
    fs::{self, OpenOptions, Permissions},
    io::{self, IoSliceMut, Write},
    mem::MaybeUninit,
    os::{
        fd::OwnedFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown},
            net::UnixListener as StdListener,
        },
    },
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, Interest},
    net::{UnixListener, UnixStream},
    time::timeout,
};

const BOOT_TIMEOUT: Duration = Duration::from_secs(35);
const IO_TIMEOUT: Duration = Duration::from_secs(30);

struct Process {
    credentials: UCred,
    fd: OwnedFd,
}

impl Process {
    fn pin(credentials: UCred, uid: u32, gid: u32) -> Result<Self> {
        ensure!(
            credentials.pid.as_raw_pid() > 1
                && credentials.uid.as_raw() == uid
                && credentials.gid.as_raw() == gid,
            "incorrect Guest credentials"
        );
        Ok(Self {
            fd: pidfd_open(credentials.pid, PidfdFlags::empty())?,
            credentials,
        })
    }
    fn live(&self) -> Result<()> {
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
        ensure!(
            poll(
                &mut fds,
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 0
                })
            )? == 0,
            "Guest process exited"
        );
        Ok(())
    }
}

// Accept exactly one kernel credential per read. A descriptor-transfer message
// either sets CTRUNC or yields extra ancillary data, both of which are fatal.
fn receive(stream: &UnixStream, buf: &mut [u8]) -> io::Result<(usize, UCred)> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = net::recvmsg(
        stream,
        &mut [IoSliceMut::new(buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
    )?;
    let mut messages = control.drain();
    if msg.bytes > 0
        && !msg
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
        && let Some(RecvAncillaryMessage::ScmCredentials(creds)) = messages.next()
        && messages.next().is_none()
    {
        return Ok((msg.bytes, creds));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing or ambiguous Guest sender",
    ))
}

async fn read_frame(
    stream: &UnixStream,
    uid: u32,
    gid: u32,
    writer: &mut Option<Process>,
) -> Result<Vec<u8>> {
    let limit = if writer.is_some() {
        MAX_FRAME
    } else {
        MAX_HELLO
    };
    let mut frame = vec![0; limit];
    let mut used = 0;
    while used < limit {
        let (n, credentials) = stream
            .async_io(Interest::READABLE, || receive(stream, &mut frame[used..]))
            .await?;
        if let Some(expected) = writer.as_ref() {
            ensure!(
                credentials == expected.credentials,
                "Guest socket writer changed"
            );
        } else {
            *writer = Some(Process::pin(credentials, uid, gid)?);
        }
        let end = used + n;
        if frame[used..end].contains(&b'\n') {
            ensure!(
                frame[end - 1] == b'\n' && !frame[..end - 1].contains(&b'\n'),
                "unsolicited Guest reply"
            );
            frame.truncate(end);
            return Ok(frame);
        }
        used = end;
    }
    anyhow::bail!("oversized Guest reply")
}

/// One bootstrap connection in a new root-owned directory. No stale socket
/// or pre-existing verifier pin may be overwritten.
pub struct GuestListener {
    socket: UnixListener,
    uid: u32,
    gid: u32,
    verifier: VerifyingKey,
}

impl GuestListener {
    pub fn bind(run: &Path, uid: u32, gid: u32, verifier: &VerifyingKey) -> Result<Self> {
        ensure!(
            (1..u32::MAX).contains(&uid) && (1..u32::MAX).contains(&gid) && !verifier.is_weak(),
            "invalid Guest account or verifier"
        );
        let trusted = run.join("trusted");
        let md = trusted.symlink_metadata()?;
        ensure!(
            trusted.canonicalize()? == trusted
                && md.is_dir()
                && md.uid() == 0
                && md.gid() == gid
                && md.mode() & 0o7777 == 0o750,
            "untrusted launch directory"
        );
        for dir in run.ancestors() {
            let md = dir.symlink_metadata()?;
            ensure!(
                md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
                "untrusted launch ancestor"
            );
        }
        let key = trusted.join("verifier.pub");
        let mut file = OpenOptions::new()
            .mode(0o600)
            .create_new(true)
            .write(true)
            .open(&key)?;
        file.write_all(hex::encode(verifier.as_bytes()).as_bytes())?;
        chown(&key, None, Some(gid))?;
        file.set_permissions(Permissions::from_mode(0o440))?;
        let path = trusted.join("guest.sock");
        let fd = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        net::bind(&fd, &SocketAddrUnix::new(&path)?)?;
        sockopt::set_socket_passcred(&fd, true)?;
        chown(&path, None, Some(gid))?;
        fs::set_permissions(&path, Permissions::from_mode(0o660))?;
        net::listen(&fd, 1)?;
        Ok(Self {
            socket: UnixListener::from_std(StdListener::from(fd))?,
            uid,
            gid,
            verifier: *verifier,
        })
    }

    /// After acceptance, bind both returned PIDs to the supervisor's observed
    /// namespace and executable before issuing the first challenge.
    pub async fn accept(self, instance: Uuid, model: [u8; 32], epoch: u64) -> Result<Guest> {
        timeout(BOOT_TIMEOUT, async {
            let (stream, _) = self.socket.accept().await?;
            drop(self.socket);
            ensure!(
                sockopt::socket_passcred(&stream)?,
                "missing Guest credentials"
            );
            let opener = Process::pin(sockopt::socket_peercred(&stream)?, self.uid, self.gid)?;
            let mut writer = None;
            let hello = read_frame(&stream, self.uid, self.gid, &mut writer).await?;
            let guest = Guest {
                peer: Peer::hello(&hello, instance, model, epoch)?,
                verifier: self.verifier,
                grants: Grants::default(),
                opener,
                pipe: Some((stream, writer)),
                loading: false,
                ready: false,
                fenced: false,
            };
            guest.check_live()?;
            Ok(guest)
        })
        .await
        .context("Guest handshake timed out")?
    }
}

/// Single-flight privileged control stream. The ciphertext RPC path has
/// its own transport. Never share this socket with Hyper or the pool agent.
pub struct Guest {
    peer: Peer,
    verifier: VerifyingKey,
    grants: Grants,
    opener: Process,
    pipe: Option<(UnixStream, Option<Process>)>,
    loading: bool,
    ready: bool,
    fenced: bool,
}

impl Guest {
    fn writer(&self) -> Result<&Process> {
        self.pipe
            .as_ref()
            .and_then(|(_, writer)| writer.as_ref())
            .context("closed Guest pipe")
    }

    pub fn pid(&self) -> u32 {
        self.writer()
            .map_or(0, |w| w.credentials.pid.as_raw_pid() as u32)
    }

    pub fn opener(&self) -> u32 {
        self.opener.credentials.pid.as_raw_pid() as u32
    }
    pub fn sign(&self) -> [u8; 32] {
        self.peer.key.to_bytes()
    }
    pub fn dh(&self) -> [u8; 32] {
        self.peer.dh
    }

    pub fn check_live(&self) -> Result<()> {
        self.opener.live()?;
        self.writer()?.live()
    }

    async fn exchange<T>(
        &mut self,
        request: Value,
        check: impl FnOnce(&Peer, &Value) -> Result<T>,
    ) -> Result<T> {
        self.check_live()?;
        ensure!(
            !self.fenced || request["op"] == "revoke" || request["op"] == "fence",
            "Guest fenced"
        );
        let data = encode(&request)?;
        // Taking ownership makes timeout, protocol failure and cancellation
        // terminal. A delayed response cannot be assigned to the next command.
        let (mut stream, mut writer) = self.pipe.take().context("Guest control closed")?;
        let uid = self.opener.credentials.uid.as_raw();
        let gid = self.opener.credentials.gid.as_raw();
        let frame = timeout(IO_TIMEOUT, async {
            stream.write_all(&data).await?;
            read_frame(&stream, uid, gid, &mut writer).await
        })
        .await
        .context("Guest control timeout")??;
        let response = check(&self.peer, &decode(&frame, false)?)?;
        if request["op"] != "revoke" {
            self.pipe = Some((stream, writer));
            self.check_live()?;
        }
        Ok(response)
    }

    async fn ack(&mut self, cmd: Value, field: &str) -> Result<()> {
        self.exchange(cmd, |_, v| {
            ensure!(v[field] == true, "Guest rejected {field}");
            Ok(())
        })
        .await
    }

    /// Only use a context rebuilt and validated against a live Loran challenge.
    pub async fn prove(&mut self, purpose: Purpose, context: [u8; 32]) -> Result<[u8; 64]> {
        ensure!(
            purpose != Purpose::ServeSession || self.ready,
            "engine not ready"
        );
        self.grants.challenge(purpose, context, now_ms())?;
        let request = json!({
            "op":"prove",
            "purpose":purpose.as_str(),
            "context":hex::encode(context),
            "instance":self.peer.instance,
            "model":hex::encode(self.peer.model)
        });
        self.exchange(request, |peer, reply| peer.proof(reply, purpose, context))
            .await
    }

    async fn push(&mut self, ticket: &Value, purpose: Purpose) -> Result<Ticket> {
        let runtime = purpose == Purpose::RuntimeAdmission;
        let grant = self
            .grants
            .ticket(&self.peer, &self.verifier, ticket, purpose, now_ms())?;
        let (op, ok) = if runtime {
            ("admit", "admitted")
        } else {
            ("serve", "active")
        };
        self.ack(
            json!({"op":op,"claims":ticket["claims"],"signature":ticket["signature"]}),
            ok,
        )
        .await?;
        ensure!(
            grant.grant.expires > now_ms(),
            "Guest ticket expired in transit"
        );
        Ok(grant)
    }

    /// Initial admission and subsequent signed renewals use the same operation.
    pub async fn admit(&mut self, ticket: &Value) -> Result<()> {
        let approved = self.push(ticket, Purpose::RuntimeAdmission).await?;
        self.grants.admission = Some(approved.grant);
        self.grants.launch = Some(approved.launch);
        Ok(())
    }

    /// Call only after authorization, model verification and read-only publication.
    pub async fn load_public(&mut self) -> Result<()> {
        self.grants.check_admission(now_ms())?;
        ensure!(!self.loading, "model already loading");
        self.ack(
            json!({"op":"load-public","model":hex::encode(self.peer.model)}),
            "loading",
        )
        .await?;
        self.loading = true;
        self.grants.check_admission(now_ms())?;
        Ok(())
    }

    /// This is the Guest readiness signal. The supervisor checks GPU ownership independently.
    pub async fn health(&mut self) -> Result<bool> {
        self.grants.check_admission(now_ms())?;
        self.ready = self
            .exchange(json!({"op":"health"}), |_, v| {
                v["ready"].as_bool().context("invalid health reply")
            })
            .await?;
        ensure!(!self.ready || self.loading, "unexpected Guest readiness");
        self.grants.check_admission(now_ms())?;
        Ok(self.ready)
    }

    /// Initial serving grants and renewals are scoped to a single transcript.
    pub async fn serve(&mut self, ticket: &Value) -> Result<()> {
        ensure!(self.ready, "engine not ready");
        let approved = self.push(ticket, Purpose::ServeSession).await?;
        self.grants
            .sessions
            .insert(approved.channel, approved.grant);
        Ok(())
    }

    pub async fn revoke_session(&mut self, channel: [u8; 32], id: [u8; 16]) -> Result<()> {
        ensure!(
            self.grants
                .sessions
                .get(&channel)
                .is_some_and(|g| g.id == id),
            "unknown or superseded session"
        );
        self.ack(
            json!({"op":"revoke-session","channel":hex::encode(channel),"id":hex::encode(id)}),
            "closed",
        )
        .await?;
        self.grants.sessions.remove(&channel);
        Ok(())
    }

    pub async fn fence(&mut self) -> Result<()> {
        self.fenced = true;
        self.ready = false;
        self.grants = Grants::default();
        self.ack(json!({"op":"fence"}), "fenced").await
    }

    pub async fn revoke(&mut self) -> Result<()> {
        self.fenced = true;
        self.ready = false;
        self.grants = Grants::default();
        self.ack(json!({"op":"revoke"}), "closed").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[tokio::test]
    async fn require_the_same_writer_even_if_the_socket_is_passed_to_another_process() -> Result<()>
    {
        let (stream, mut sender) = UnixStream::pair()?;
        sockopt::set_socket_passcred(&stream, true)?;
        let opener = sockopt::socket_peercred(&stream)?;
        let uid = opener.uid.as_raw();
        let gid = opener.gid.as_raw();
        let mut writer = None;
        sender.write_all(b"{\"ready\":").await?;
        let (frame, tail) = tokio::join!(read_frame(&stream, uid, gid, &mut writer), async {
            tokio::task::yield_now().await;
            sender.write_all(b"true}\n").await
        });
        tail?;
        assert_eq!(decode(&frame?, false)?, json!({"ready":true}));
        let peer = writer.as_ref().unwrap();
        assert_eq!(peer.credentials, opener);
        peer.live()?;
        assert!(Process::pin(opener, uid ^ 1, gid).is_err());
        assert!(Process::pin(opener, uid, gid ^ 1).is_err());

        // SO_PEERCRED still names the opener. SCM_CREDENTIALS must expose
        // the second writer even when the UID and GID remain unchanged.
        let fd = OwnedFd::from(sender.into_std()?);
        let result = std::process::Command::new("/usr/bin/printf")
            .arg("true\n")
            .stdout(fd)
            .status()?;
        ensure!(result.success(), "could not write inherited stream");
        let err = read_frame(&stream, uid, gid, &mut writer)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("writer changed"));
        Ok(())
    }

    #[tokio::test]
    async fn cancellation_closes_the_stream_and_fences_late_replies() -> Result<()> {
        let (stream, _unresponsive) = UnixStream::pair()?;
        sockopt::set_socket_passcred(&stream, true)?;
        let creds = sockopt::socket_peercred(&stream)?;
        let pin = || Process::pin(creds, creds.uid.as_raw(), creds.gid.as_raw());
        let key = SigningKey::from_bytes(&[3; 32]).verifying_key();
        let mut guest = Guest {
            peer: Peer {
                key,
                dh: [5; 32],
                model: [7; 32],
                epoch: 1,
                instance: Uuid::from_u128(1),
            },
            verifier: key,
            grants: Grants::default(),
            opener: pin()?,
            pipe: Some((stream, Some(pin()?))),
            loading: false,
            ready: false,
            fenced: false,
        };
        guest.check_live()?;
        assert!(
            timeout(Duration::from_millis(10), guest.fence())
                .await
                .is_err()
        );
        assert!(guest.check_live().is_err());
        assert!(guest.revoke().await.is_err());
        Ok(())
    }
}
