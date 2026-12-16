//! One verified channel per authenticated socket. Only signed routes and
//! opaque bounded payloads cross this boundary. Application codecs live in the Front.
use actr_protocol::signed_json;
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    task::JoinSet,
    time::timeout,
};
const LIMIT: usize = 1 << 20;
const MAX_LINE: usize = 1_500_000;
const DEADLINE: Duration = Duration::from_secs(32);

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Failure {
    Denied,
    Failed,
}
pub(crate) trait Transport: Send + Sync + 'static {
    fn call<'a>(
        &'a self,
        session: usize,
        method: &'a str,
        payload: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, Failure>> + Send + 'a>>;
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    method: String,
    payload: String,
    rpc_id: Option<u64>,
}

fn parse(line: &[u8], routes: &[String], prior: u64) -> Result<(Call, Vec<u8>)> {
    ensure!(
        line.last() == Some(&b'\n') && line.len() < MAX_LINE,
        "oversized or incomplete call"
    );
    let req: Call = serde_json::from_value(signed_json::parse(line)?)
        .map_err(|_| anyhow::anyhow!("invalid call"))?;
    ensure!(
        routes.contains(&req.method) && req.rpc_id.is_none_or(|id| id > prior && id < 1 << 53),
        "route or identifier not allowed"
    );
    let payload = STANDARD
        .decode(&req.payload)
        .context("invalid payload encoding")?;
    ensure!(
        payload.len() <= LIMIT && STANDARD.encode(&payload) == req.payload,
        "invalid opaque payload"
    );
    Ok((req, payload))
}
pub(crate) async fn serve(
    socket: UnixStream,
    t: Arc<impl Transport>,
    routes: Vec<String>,
) -> Result<()> {
    let (read, mut output) = socket.into_split();
    let mut reader = BufReader::new(read);
    let mut incoming = Vec::new();
    let mut pending = JoinSet::new();
    let mut eof = false;
    let mut last = 0;
    let mut parallel = None;
    while !eof || !pending.is_empty() {
        let allow = parallel == Some(true) || pending.is_empty();
        let budget = MAX_LINE
            .checked_sub(incoming.len())
            .context("oversized call")?;
        let mut limited = (&mut reader).take(budget as u64);
        tokio::select! {
            biased;
            Some(reply)=pending.join_next(),if !pending.is_empty()=>{
                let (id,result):(Option<u64>,Result<Vec<u8>,Failure>)=reply?;
                let mut reply=match result {
                    Ok(payload) if payload.len()<=LIMIT=>json!({"payload":STANDARD.encode(&payload)}),
                    Ok(_)=>anyhow::bail!("oversized reply"),
                    Err(error)=>json!({"error":error}),
                };
                if let Some(id)=id {reply["rpc_id"]=id.into();}
                let mut wire=serde_json::to_vec(&reply)?;
                wire.push(b'\n');
                timeout(DEADLINE,output.write_all(&wire)).await??;
            },
            n=limited.read_until(b'\n',&mut incoming),if !eof && allow && pending.len()<128=>{
                if n?==0 && incoming.is_empty(){eof=true;continue;}
                let (req,payload)=parse(&incoming,&routes,last)?;
                incoming.clear();
                ensure!(*parallel.get_or_insert(req.rpc_id.is_some())==req.rpc_id.is_some(),"mixed correlation modes");
                last=req.rpc_id.unwrap_or(0);
                let channel=t.clone();
                pending.spawn(async move{
                    let result=timeout(DEADLINE,channel.call(0,&req.method,payload)).await.unwrap_or(Err(Failure::Failed));
                    (req.rpc_id,result)
                });
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Echo;
    impl Transport for Echo {
        fn call<'a>(
            &'a self,
            session: usize,
            method: &'a str,
            payload: Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, Failure>> + Send + 'a>> {
            Box::pin(async move {
                assert_eq!(session, 0);
                assert_eq!(method, "example.Files.Read");
                Ok(payload)
            })
        }
    }

    #[tokio::test]
    async fn only_the_approved_opaque_payload_crosses_the_socket() -> Result<()> {
        let (a, mut b) = UnixStream::pair()?;
        let approved = vec!["example.Files.Read".to_owned()];
        let task = tokio::spawn(serve(a, Arc::new(Echo), approved));
        b.write_all(b"{\"rpc_id\":2,\"method\":\"example.Files.Read\",\"payload\":\"AQI=\"}\n")
            .await?;
        b.shutdown().await?;
        let mut reply = Vec::new();
        b.read_to_end(&mut reply).await?;
        task.await??;
        assert_eq!(
            signed_json::parse(&reply)?,
            json!({"rpc_id":2,"payload":"AQI="})
        );
        Ok(())
    }
    #[test]
    fn exact_signed_route_and_monotonic_correlation() {
        let routes = vec!["example.Files.Read".to_owned()];
        let call = |id: u64, route: &str| {
            format!("{}\n", json!({"rpc_id":id,"method":route,"payload":"AA=="}))
        };
        let raw = call(7, "example.Files.Read");
        assert!(parse(raw.as_bytes(), &routes, 6).is_ok());
        assert!(parse(raw.as_bytes(), &routes, 7).is_err());
        assert!(parse(call(9, "example.Files.Admin").as_bytes(), &routes, 1).is_err());
        assert!(parse(call(9, "Read").as_bytes(), &routes, 1).is_err());
        assert!(parse(raw.trim().as_bytes(), &routes, 6).is_err());
    }
}
