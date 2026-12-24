//! Shared validation for ASP HTTPS endpoints (`https://<domain>:<port>/`).

pub(crate) fn is_valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.is_ascii()
        && domain.contains('.')
        && domain
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.as_bytes().first().is_some_and(u8::is_ascii_lowercase))
        && domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

pub(crate) fn is_valid_port(port: u16) -> bool {
    port >= 1
}

/// Parse an ASP URL of the form `https://<domain>[:<port>][/]`.
/// Rejects userinfo, query strings, fragments, non-root paths, IP literals, and invalid ports.
pub(crate) fn parse_asp_url(raw: &str) -> Result<(String, u16), &'static str> {
    let rest = raw
        .strip_prefix("https://")
        .ok_or("ASP URL must use https://")?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.bytes().any(|b| {
            matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | b'[' | b']') || b.is_ascii_whitespace()
        })
    {
        return Err("ASP URL contains unexpected authority or path components");
    }
    let (host, port) = match authority.split_once(':') {
        None => (authority, 443u16),
        Some((h, p)) => {
            if p.is_empty()
                || p.contains(':')
                || p.starts_with('0')
                || !p.bytes().all(|b| b.is_ascii_digit())
            {
                return Err("ASP URL has invalid port");
            }
            let parsed = p.parse::<u16>().map_err(|_| "ASP URL port out of range")?;
            if !is_valid_port(parsed) {
                return Err("ASP URL port out of range");
            }
            (h, parsed)
        }
    };
    if !is_valid_domain(host) {
        return Err("ASP URL has invalid domain");
    }
    Ok((host.to_owned(), port))
}

/// Validate canonical enrolled `asp_url` (`https://<expected_domain>:<port>/`) and return the port.
pub(crate) fn validate_asp_url_for_domain(
    url: &str,
    expected_domain: &str,
) -> Result<u16, &'static str> {
    if !is_valid_domain(expected_domain) {
        return Err("invalid ASP domain");
    }
    let (host, port) = parse_asp_url(url)?;
    if host != expected_domain || url != format!("https://{expected_domain}:{port}/") {
        return Err("ASP URL does not match enrolled domain");
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_https_domains_and_ports() {
        assert_eq!(parse_asp_url("https://asp.example.com"), Ok(("asp.example.com".into(), 443)));
        assert_eq!(parse_asp_url("https://asp.example.com/"), Ok(("asp.example.com".into(), 443)));
        assert_eq!(parse_asp_url("https://asp.example.com:1"), Ok(("asp.example.com".into(), 1)));
        assert_eq!(parse_asp_url("https://asp.example.com:8443/"), Ok(("asp.example.com".into(), 8443)));
        assert_eq!(parse_asp_url("https://asp.example.com:18453/"), Ok(("asp.example.com".into(), 18453)));
        assert_eq!(parse_asp_url("https://asp.example.com:19443"), Ok(("asp.example.com".into(), 19443)));
        assert_eq!(parse_asp_url("https://asp.example.com:65535/"), Ok(("asp.example.com".into(), 65535)));
        assert_eq!(validate_asp_url_for_domain("https://asp.example.com:443/", "asp.example.com"), Ok(443));
        assert_eq!(validate_asp_url_for_domain("https://asp.example.com:19443/", "asp.example.com"), Ok(19443));
    }

    #[test]
    fn rejects_invalid_asp_urls_and_mismatches() {
        for bad in [
            "",
            "http://asp.example.com:8443/",
            "https://",
            "https:///",
            "https://asp.example.com:0/",
            "https://asp.example.com:08443/",
            "https://asp.example.com:65536/",
            "https://asp.example.com:/",
            "https://asp.example.com:80:443/",
            "https://user:pass@asp.example.com:8443/",
            "https://asp.example.com:8443/?a=1",
            "https://asp.example.com:8443/#frag",
            "https://asp.example.com:8443/path",
            "https://asp.example.com:8443//",
            "https://127.0.0.1:8443/",
            "https://[::1]:8443/",
            "https://ASP.example.com:8443/",
            "https://asp.example.com.:8443/",
            "https://localhost:8443/",
            "https://asp.example.com:8443\\bad",
            "https://asp.example.com:8443/ ",
        ] {
            assert!(parse_asp_url(bad).is_err(), "expected error for {bad:?}");
        }
        assert!(validate_asp_url_for_domain("https://asp.example.com:8443", "asp.example.com").is_err());
        assert!(validate_asp_url_for_domain("https://other.example.com:8443/", "asp.example.com").is_err());
        assert!(validate_asp_url_for_domain("https://asp.example.com/", "asp.example.com").is_err());
    }
}
