//! A single-use token exchange with an image-pinned metadata endpoint.
//! Transport success never authenticates provisioning data. The caller must
//! validate the input against the measured Fresh ASP profile.
use crate::cloud::Cloud;
use anyhow::{Context, Result, ensure};
use std::{
    io::{Read, Write},
    net::{SocketAddrV4, TcpStream},
    time::{Duration, Instant},
};

const HEADER_LIMIT: usize = 16 << 10;
const TOKEN_LIMIT: usize = 4096;
const DATA_LIMIT: usize = 32768;
const TOTAL: Duration = Duration::from_secs(8);

fn remaining(until: Instant) -> Result<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    ensure!(!left.is_zero(), "metadata deadline exceeded");
    Ok(left.min(Duration::from_secs(2)))
}

// Retry only connection establishment. Never replay a request after sending
// any bytes. A fresh socket for each step rules out response reuse.
fn exchange(
    address: SocketAddrV4,
    until: Instant,
    mut request: &[u8],
    limit: usize,
) -> Result<Option<Vec<u8>>> {
    let connect = || -> Result<TcpStream> {
        TcpStream::connect_timeout(&address.into(), remaining(until)?)
            .map_err(|_| anyhow::anyhow!("metadata connection failed"))
    };
    let mut stream = connect().or_else(|_| connect())?;
    while !request.is_empty() {
        stream.set_write_timeout(Some(remaining(until)?))?;
        let n = stream.write(request)?;
        ensure!(n != 0, "metadata request interrupted");
        request = &request[n..];
    }
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        stream.set_read_timeout(Some(remaining(until)?))?;
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ensure!(
            raw.len() + n <= HEADER_LIMIT + limit,
            "metadata response too large"
        );
        raw.extend_from_slice(&buf[..n]);
    }
    remaining(until)?;
    response(&raw, limit)
}

fn response(raw: &[u8], limit: usize) -> Result<Option<Vec<u8>>> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("missing metadata headers")?;
    let body = &raw[end + 4..];
    ensure!(
        end + 4 <= HEADER_LIMIT && body.len() <= limit,
        "metadata response too large"
    );
    let header = std::str::from_utf8(&raw[..end]).context("invalid metadata framing")?;
    let mut lines = header.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let code = status
        .strip_prefix("HTTP/1.1 ")
        .context("unexpected metadata protocol")?;
    let code = code.split_once(' ').map_or(code, |(code, _)| code);
    ensure!(
        status.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) && matches!(code, "200" | "404"),
        "metadata request refused"
    );
    if code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()) {
        eprintln!("ACTRIUM_USER_DATA http_status={code}");
    }
    let mut length = None;
    let mut close = false;
    for line in lines {
        let (name, value) = line.split_once(':').context("invalid metadata header")?;
        ensure!(
            !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && value.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
            "invalid metadata header"
        );
        let value = value.trim_matches(' ');
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let n: usize = value.parse().context("invalid metadata length")?;
                ensure!(
                    length.replace(n).is_none() && n.to_string() == value,
                    "ambiguous metadata length"
                );
            }
            "connection" => {
                ensure!(
                    !close && value.eq_ignore_ascii_case("close"),
                    "unexpected metadata connection"
                );
                close = true;
            }
            "transfer-encoding" | "content-encoding" | "content-range" | "location" | "upgrade"
            | "trailer" => {
                anyhow::bail!("unsupported metadata response")
            }
            _ => {}
        }
    }
    ensure!(
        length.map_or(close, |n| n == body.len()),
        "incomplete metadata response"
    );
    if code == "404" || (code == "200" && body.is_empty() && length == Some(0)) {
        return Ok(None);
    }
    ensure!(!body.is_empty(), "empty metadata response");
    Ok(Some(body.to_vec()))
}

fn session(addr: SocketAddrV4, provider: Cloud, until: Instant) -> Result<Option<Vec<u8>>> {
    let token_header = provider.token_header();
    let ip = addr.ip();
    let put = format!(
        "PUT /latest/api/token HTTP/1.1\r\nHost: {ip}\r\n{token_header}-ttl-seconds: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    eprintln!("ACTRIUM_USER_DATA stage=token");
    let token = exchange(addr, until, put.as_bytes(), TOKEN_LIMIT)?
        .context("metadata token unavailable")?;
    ensure!(
        token.iter().all(u8::is_ascii_graphic),
        "invalid metadata token"
    );
    let mut get =
        format!("GET /latest/user-data HTTP/1.1\r\nHost: {ip}\r\n{token_header}: ").into_bytes();
    get.extend_from_slice(&token);
    get.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    eprintln!("ACTRIUM_USER_DATA stage=fetch");
    exchange(addr, until, &get, DATA_LIMIT)
}

#[cfg(target_os = "linux")]
pub(super) fn fetch(provider: Cloud) -> Result<Option<Vec<u8>>> {
    session(
        SocketAddrV4::new(provider.address(), 80),
        provider,
        Instant::now() + TOTAL,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::{Ipv4Addr, SocketAddr, TcpListener},
        thread,
    };

    fn run(replies: Vec<Vec<u8>>) -> Result<Option<Vec<u8>>> {
        run_for(Cloud::Alibaba, replies)
    }

    fn run_for(provider: Cloud, replies: Vec<Vec<u8>>) -> Result<Option<Vec<u8>>> {
        let header = match provider {
            Cloud::Alibaba => "X-aliyun-ecs-metadata-token",
            Cloud::Aws => "X-aws-ec2-metadata-token",
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        listener.set_nonblocking(true).unwrap();
        let server = thread::spawn(move || {
            for (step, response) in replies.into_iter().enumerate() {
                let until = Instant::now() + Duration::from_secs(2);
                let mut stream = loop {
                    if let Ok((s, _)) = listener.accept() {
                        break s;
                    }
                    assert!(Instant::now() < until, "missing metadata request");
                    thread::sleep(Duration::from_millis(2));
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 256];
                    let n = stream.read(&mut b).unwrap();
                    assert!(n > 0 && bytes.len() < 1024);
                    bytes.extend_from_slice(&b[..n]);
                }
                let ip = address.ip();
                let expected = if step == 0 {
                    format!(
                        "PUT /latest/api/token HTTP/1.1\r\nHost: {ip}\r\n{header}-ttl-seconds: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    format!(
                        "GET /latest/user-data HTTP/1.1\r\nHost: {ip}\r\n{header}: a+/=\r\nConnection: close\r\n\r\n"
                    )
                };
                assert!(bytes == expected.as_bytes(), "unexpected metadata request");
                for chunk in response.chunks(83) {
                    stream.write_all(chunk).unwrap();
                }
            }
        });
        let result = session(address, provider, Instant::now() + TOTAL);
        server.join().unwrap();
        result
    }

    fn reply(data: &[u8]) -> Vec<u8> {
        let mut msg = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            data.len()
        )
        .into_bytes();
        msg.extend_from_slice(data);
        msg
    }

    #[test]
    fn only_authenticated_absence_is_optional() {
        let payload = vec![0x91; DATA_LIMIT];
        let token = reply(b"a+/=");
        assert_eq!(
            run(vec![token.clone(), reply(&payload)]).unwrap(),
            Some(payload)
        );
        assert!(run(vec![token.clone(), reply(b"")]).unwrap().is_none());
        assert!(run(vec![token.clone(), reply(b" ")]).unwrap().is_some());
        let missing = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
        assert!(run(vec![token, missing.clone()]).unwrap().is_none());
        assert!(run(vec![missing]).is_err());
    }

    #[test]
    fn rejects_fallback_injection_redirect_and_oversize() {
        for bad in [
            b"".as_slice(),
            b"abc\r\nX-Injected: text",
            b"abc ",
            b"abc\0",
            &vec![42; TOKEN_LIMIT + 1],
        ] {
            let err = run(vec![reply(bad)]).unwrap_err();
            assert!(!format!("{err:#}").contains("abc"));
        }
        for bad in [
            b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 401 Denied\r\nConnection: close\r\n\r\n".to_vec(),
            reply(&vec![0; DATA_LIMIT + 1]),
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec(),
        ] {
            assert!(run(vec![reply(b"a+/="), bad]).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_or_incomplete_framing() {
        for line in [
            "Content-Length: 1\r\ncontent-length: 1",
            "Content-Length: 2",
            "Content-Length: 0",
            "Content-Length: +1",
            "Content-Length: 1\r\nTransfer-Encoding: chunked",
            "Content-Length: 1\r\nLocation: /elsewhere",
            "Content-Length: 1\r\nX-Test: a\nb",
            "Content-Length: 1\r\n    Content-Length: 1",
            "Content-Encoding: gzip",
        ] {
            let msg = format!("HTTP/1.1 200 OK\r\n{line}\r\n\r\na");
            assert!(response(msg.as_bytes(), DATA_LIMIT).is_err());
        }
        assert!(response(b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\na", DATA_LIMIT).is_err());
        let msg = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nX-Test: {}\r\n\r\nb",
            "c".repeat(HEADER_LIMIT)
        );
        assert!(response(msg.as_bytes(), DATA_LIMIT).is_err());
    }

    #[test]
    fn stalled_peer_cannot_extend_the_session_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        // A connection queued in the listener's backlog cannot return data.
        // It must time out rather than fall back to an anonymous request.
        let deadline = Instant::now() + Duration::from_millis(50);
        assert!(session(address, Cloud::Aws, deadline).is_err());
        listener.set_nonblocking(true).unwrap();
        let (mut connection, _) = listener.accept().unwrap();
        connection.set_nonblocking(false).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut bytes = Vec::new();
        connection.read_to_end(&mut bytes).unwrap();
        assert!(bytes.starts_with(b"PUT /latest/api/token "));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn each_provider_uses_only_its_own_token_protocol() {
        for (provider, ip) in [
            (Cloud::Aws, "169.254.169.254"),
            (Cloud::Alibaba, "100.100.100.200"),
        ] {
            assert_eq!(provider.address().to_string(), ip);
            let token = reply(b"a+/=");
            let missing = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
            assert_eq!(
                run_for(provider, vec![token.clone(), reply(b"data")]).unwrap(),
                Some(b"data".to_vec())
            );
            assert!(
                run_for(provider, vec![token.clone(), missing.clone()])
                    .unwrap()
                    .is_none()
            );
            assert!(run_for(provider, vec![missing]).is_err());
            let redirect =
                b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n".to_vec();
            assert!(run_for(provider, vec![redirect.clone()]).is_err());
            assert!(run_for(provider, vec![token, redirect]).is_err());
            assert!(
                session(
                    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                    provider,
                    Instant::now()
                )
                .is_err()
            );
        }
    }
}
