//! Resource authorization only. Hyper handles authenticated application traffic.
#[path = "peer.rs"]
mod peer;
use super::*;
use std::os::unix::fs::PermissionsExt;
use tokio::{
    net::UnixListener,
    time::{MissedTickBehavior, interval},
};

struct Session {
    grant: Grant,
    peer: peer::Connection,
}

impl Session {
    fn inactive(&mut self) -> bool {
        !self.peer.active()
    }
    async fn retire(&self, auth: &Auth<'_>, guest: &mut Guest) -> Result<()> {
        auth.close(guest, &self.grant).await?;
        eprintln!("Serving grant revoked and its channel closed");
        Ok(())
    }
    async fn renew(
        &mut self,
        auth: &Auth<'_>,
        host: &mut Host<'_>,
        runtime: &Grant,
    ) -> Result<bool> {
        let dh = self.grant.challenge.peer_dh.context("missing client key")?;
        let Ok(proof) = self.peer.proof(auth, runtime, Some(&self.grant)).await else {
            return Ok(false);
        };
        // Retire the replacement grant if delivery fails after the rotation.
        self.grant = auth
            .session(host.guest, runtime, dh, Some(&self.grant), proof)
            .await?;
        if self.peer.publish(auth, runtime, &self.grant).await.is_err() {
            return Ok(false);
        }
        eprintln!("Serving grant renewed on its existing channel");
        Ok(true)
    }
}

async fn accept_peer(
    socket: tokio::net::UnixStream,
    auth: &Auth<'_>,
    host: &mut Host<'_>,
    runtime: &Grant,
    connected: &[Session],
) -> Result<Option<Session>> {
    let Ok(mut peer) = peer::Connection::open(socket).await else {
        return Ok(None);
    };
    if connected
        .iter()
        .any(|s| s.grant.challenge.peer_dh == Some(peer.key()))
    {
        return Ok(None);
    }
    // Unauthenticated input is scoped to this socket. A failed proof
    // cannot mutate the Guest's pending challenge or active channel.
    let Ok(proof) = peer.proof(auth, runtime, None).await else {
        return Ok(None);
    };
    host.check(auth.boot)?;
    let grant = auth
        .session(host.guest, runtime, peer.key(), None, proof)
        .await?;
    if peer.publish(auth, runtime, &grant).await.is_err() {
        auth.close(host.guest, &grant).await?;
        return Ok(None);
    }
    Ok(Some(Session { grant, peer }))
}

pub(super) struct Endpoint {
    listener: UnixListener,
    path: PathBuf,
}
impl Endpoint {
    pub(super) fn bind(boot: &Boot) -> Result<Self> {
        let path = boot.run.join("session.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self { listener, path })
    }

    pub(super) async fn run(
        &self,
        auth: &Auth<'_>,
        host: &mut Host<'_>,
        mut runtime: Grant,
        engine: (u32, u64, u64),
    ) -> Result<()> {
        let mut revoke = signal(SignalKind::user_defined1())?;
        let mut renew = signal(SignalKind::user_defined2())?;
        let mut connected: Vec<Session> = Vec::new();
        let mut timer = interval(Duration::from_secs(6));
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut last_measure = Instant::now();
        let mut next_open = tokio::time::Instant::now();
        let mut watch = interval(Duration::from_millis(250));
        watch.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let mut refresh = false;
            tokio::select! {
                biased;
                _=revoke.recv()=>{
                    if !connected.is_empty(){
                        let oldest=connected.remove(0);
                        oldest.retire(auth,host.guest).await?;
                    }
                },
                _=renew.recv()=>refresh=true,
                _=timer.tick()=>{},
                _=watch.tick(),if !connected.is_empty()=>{
                    if !connected.iter_mut().any(Session::inactive){continue;}
                },
                sock=async {
                    if next_open > tokio::time::Instant::now(){
                        tokio::time::sleep_until(next_open).await;
                    }
                    self.listener.accept().await
                },if connected.len()<16=>{
                    let (socket,_)=sock?;
                    if !socket.peer_cred().is_ok_and(|u|u.uid()==0){continue;}
                    if runtime.claims.not_after_ms.saturating_sub(now_ms())<180_000{
                        drop(socket);
                        continue;
                    }
                    let Some(session)=accept_peer(socket,auth,host,&runtime,&connected).await? else {
                        // Bound abandoned challenge reservations during the verifier window.
                        next_open=tokio::time::Instant::now()+Duration::from_secs(2);
                        continue;
                    };
                    connected.push(session);
                    eprintln!("Serving channel established");
                }
            }
            host.check(auth.boot)?;
            auth.relay.live()?;
            auth.current(&runtime)
                .await
                .context("current runtime status")?;
            ensure!(
                host.guest.health().await?,
                "engine failed after publication"
            );
            if last_measure.elapsed() >= Duration::from_secs(20) {
                let current = host.engine(auth.boot)?;
                ensure!(
                    current.0 == engine.0 && current.1 == engine.1,
                    "engine replaced"
                );
                last_measure = Instant::now();
            }
            let now = now_ms();
            let rotate = runtime.claims.not_after_ms.saturating_sub(now) < 180_000
                || (refresh && connected.is_empty());
            let mut index = 0;
            while index < connected.len() {
                let session = &mut connected[index];
                if rotate || session.inactive() {
                    let old = connected.remove(index);
                    old.retire(auth, host.guest).await?;
                    continue;
                }
                if auth.current(&session.grant).await.is_err() {
                    let old = connected.remove(index);
                    auth.fence_session(&old.grant).await?;
                    host.guest
                        .revoke_session(
                            auth.context(&old.grant)?.channel_digest,
                            old.grant.claims.id,
                        )
                        .await?;
                    continue;
                }
                if (refresh || session.grant.claims.not_after_ms.saturating_sub(now_ms()) < 65_000)
                    && !session.renew(auth, host, &runtime).await?
                {
                    connected.remove(index).retire(auth, host.guest).await?;
                    continue;
                }
                index += 1;
            }
            if rotate {
                // Serving receipts pin an exact admission ID. Drain them before
                // rotation and never carry old session keys into a new parent.
                runtime = auth
                    .admission(host.guest, host.volume, Some(&runtime))
                    .await?;
                auth.ready(&runtime).await?;
            }
        }
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
