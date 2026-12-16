//! Serving channels. External authorization is separate from the authenticated
//! Hyper RPC connection. Only the isolated local fixture accepts RPC input.
#[path = "peer.rs"]
mod peer;
use super::*;
use std::os::unix::fs::PermissionsExt;
use tokio::{
    net::UnixListener,
    task::JoinHandle,
    time::{MissedTickBehavior, interval},
};

enum Owner {
    Local {
        transport: Arc<RelayTransport>,
        rpc: JoinHandle<Result<()>>,
    },
    External(peer::Connection),
}
struct Session {
    grant: Grant,
    owner: Owner,
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Owner::Local { transport, rpc } = &self.owner {
            transport.revoke_all();
            rpc.abort();
        }
    }
}

impl Session {
    fn inactive(&mut self) -> bool {
        match &mut self.owner {
            Owner::Local { transport, rpc } => rpc.is_finished() || transport.check().is_err(),
            Owner::External(peer) => !peer.active(),
        }
    }
    async fn retire(&self, auth: &Auth<'_>, guest: &mut Guest) -> Result<()> {
        if let Owner::Local { transport, rpc } = &self.owner {
            transport.revoke(0)?;
            rpc.abort();
        }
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
        let proof = match &mut self.owner {
            Owner::External(peer) => match peer.proof(auth, runtime, Some(&self.grant)).await {
                Ok(proof) => Some(proof),
                Err(_) => return Ok(false),
            },
            Owner::Local { .. } => None,
        };
        let (next, verified) = auth
            .session(host.guest, runtime, dh, Some(&self.grant), proof)
            .await?;
        // Retirement must target the replacement even when delivery fails.
        self.grant = next;
        match &mut self.owner {
            Owner::Local { transport, .. } => transport.renew(0, &verified)?,
            Owner::External(peer) => {
                if peer.publish(auth, runtime, &self.grant).await.is_err() {
                    return Ok(false);
                }
            }
        }
        eprintln!("Serving grant renewed on its existing channel");
        Ok(true)
    }
}

async fn accept_external(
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
    let (grant, _) = auth
        .session(host.guest, runtime, peer.key(), None, Some(proof))
        .await?;
    if peer.publish(auth, runtime, &grant).await.is_err() {
        auth.close(host.guest, &grant).await?;
        return Ok(None);
    }
    Ok(Some(Session {
        grant,
        owner: Owner::External(peer),
    }))
}

pub(super) struct Endpoint {
    listener: UnixListener,
    path: PathBuf,
}
impl Endpoint {
    pub(super) fn bind(boot: &Boot) -> Result<Self> {
        let path = boot.run.join("front.sock");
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
        let external = auth.boot.spec.front_mode == "external";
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
                _=watch.tick(),if external && !connected.is_empty()=>{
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
                    let session=if external {
                        let Some(s)=accept_external(socket,auth,host,&runtime,&connected).await? else{
                            // Keep abandoned challenge reservations below the
                            // verifier limit across the 120-second window.
                            next_open=tokio::time::Instant::now()+Duration::from_secs(2);
                            continue;
                        };
                        s
                    }else{
                        host.check(auth.boot)?;
                        let (grant,transport)=auth.open(host.guest,&runtime).await.context("verify serving channel")?;
                        let rpc=tokio::spawn(rpc::serve(socket,transport.clone(),auth.boot.spec.routes.clone()));
                        Session{grant,owner:Owner::Local{transport,rpc}}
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
                    if let Owner::Local { transport, .. } = &old.owner {
                        transport.revoke_all();
                    }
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
