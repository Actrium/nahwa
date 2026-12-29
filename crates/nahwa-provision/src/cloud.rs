//! DMI selects one fixed IMDSv2 protocol. It cannot authenticate User Data.
use anyhow::{Result, bail, ensure};
use std::{fs, io, net::Ipv4Addr, path::Path};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Cloud {
    Alibaba,
    Aws,
}

impl Cloud {
    pub(super) fn address(self) -> Ipv4Addr {
        match self {
            Self::Alibaba => Ipv4Addr::new(100, 100, 100, 200),
            Self::Aws => Ipv4Addr::new(169, 254, 169, 254),
        }
    }

    pub(super) fn token_header(self) -> &'static str {
        match self {
            Self::Alibaba => "X-aliyun-ecs-metadata-token",
            Self::Aws => "X-aws-ec2-metadata-token",
        }
    }
}

fn field(dir: &Path, name: &str) -> Result<String> {
    match fs::read_to_string(dir.join(name)) {
        Ok(raw) => {
            let value = raw.strip_suffix('\n').unwrap_or(&raw);
            ensure!(
                value.len() <= 4096 && !value.contains(char::is_control),
                "invalid DMI field"
            );
            Ok(value.trim().to_owned())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(_) => bail!("DMI read failed"),
    }
}

// Inspect both fields before bringing up a NIC. Never probe an endpoint
// to identify a provider or infer EC2 from an ambiguous UUID prefix.
pub(super) fn with_provider<T>(
    dir: &Path,
    fetch: impl FnOnce(Cloud) -> Result<Option<T>>,
) -> Result<Option<T>> {
    let product = field(dir, "product_name")?;
    let vendor = field(dir, "sys_vendor")?;
    match (product.as_str(), vendor.as_str()) {
        ("Alibaba Cloud ECS", "Amazon EC2") => {
            eprintln!("ACTRIUM_USER_DATA stage=dmi result=conflict");
            bail!("conflicting cloud identifiers")
        }
        ("Alibaba Cloud ECS", _) => fetch(Cloud::Alibaba),
        (_, "Amazon EC2") => fetch(Cloud::Aws),
        _ => {
            eprintln!("ACTRIUM_USER_DATA stage=dmi result=unknown");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unique_exact_markers_can_start_a_session() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let never = |_| -> Result<Option<Cloud>> { panic!("unexpected network setup") };
        assert_eq!(with_provider(root, never)?, None);
        fs::write(
            root.join("product_uuid"),
            "ec2abcdef-aaaa-bbbb-cccc-dddddddddddd",
        )?;
        for (product, vendor) in [
            ("KVM", "Xen"),
            ("Alibaba Cloud ECS guest", "Alibaba Cloud"),
            ("Virtual Machine", "Amazon EC2 clone"),
            ("OpenStack Nova", "QEMU"),
        ] {
            fs::write(root.join("product_name"), product)?;
            fs::write(root.join("sys_vendor"), vendor)?;
            assert_eq!(with_provider(root, never)?, None);
        }
        fs::write(root.join("product_name"), "Alibaba Cloud ECS\n")?;
        fs::write(root.join("sys_vendor"), "Alibaba Cloud\n")?;
        assert_eq!(with_provider(root, |c| Ok(Some(c)))?, Some(Cloud::Alibaba));
        fs::write(root.join("sys_vendor"), "Amazon EC2\n")?;
        assert!(with_provider(root, never).is_err());
        fs::write(root.join("product_name"), "c7i.large\n")?;
        assert_eq!(with_provider(root, |c| Ok(Some(c)))?, Some(Cloud::Aws));
        let mut attempts = vec![];
        let result: Result<Option<()>> = with_provider(root, |provider| {
            attempts.push(provider);
            bail!("token refused")
        });
        assert!(result.is_err());
        assert_eq!(attempts, [Cloud::Aws]);
        fs::write(root.join("product_name"), b"bad\0field")?;
        assert!(with_provider(root, never).is_err());
        Ok(())
    }
}
