//! Restrict runtime endpoints to the operator-approved application origin.
//! Hyper performs discovery and signature verification.
use anyhow::{Result, ensure};
use reqwest::Url;

pub(super) fn endpoint(raw: &str, scheme: &str, domain: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    ensure!(
        url.scheme() == scheme
            && url.host_str() == Some(domain)
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.as_str() == raw,
        "endpoint outside approved origin"
    );
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authority_cannot_be_changed_by_a_link() {
        assert!(endpoint("https://app.example/issuer", "https", "app.example").is_ok());
        for s in [
            "https://app.example.evil/issuer",
            "https://app.example@host.example/issuer",
            "https://person@app.example/issuer",
            "https://app.example:9999/issuer",
            "https://app.example/issuer?x",
            "http://app.example/issuer",
            "https://app.example/../issuer",
        ] {
            assert!(endpoint(s, "https", "app.example").is_err());
        }
    }
}
