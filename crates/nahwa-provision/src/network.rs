//! Enable the network units only for a validated Fresh ASP registration.
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::net::Ipv4Addr;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    mac: String,
    dns: Option<Ipv4Addr>,
    ntp: Option<Ipv4Addr>,
}

impl Network {
    fn units(&self) -> (String, String) {
        let dns = self.dns.map(|ip| format!("DNS={ip}\n")).unwrap_or_default();
        let use_dns = if self.dns.is_some() { "no" } else { "yes" };
        let use_ntp = if self.ntp.is_some() { "no" } else { "yes" };
        let ntp = self.ntp.map(|ip| format!("NTP={ip}\n")).unwrap_or_default();
        (
            format!(
                "[Match]\nMACAddress={}\n[Network]\nDHCP=ipv4\nIPv6AcceptRA=no\nLinkLocalAddressing=no\n{dns}[DHCPv4]\nUseDNS={use_dns}\nUseNTP={use_ntp}\nUseHostname=no\nClientIdentifier=mac\n",
                self.mac
            ),
            format!("[Time]\nNTP=\n{ntp}FallbackNTP=\n"),
        )
    }

    pub fn validate(&self) -> Result<()> {
        let mac = if self.mac == "auto" {
            Vec::new()
        } else {
            self.mac
                .split(':')
                .map(|v| u8::from_str_radix(v, 16))
                .collect::<Result<Vec<_>, _>>()?
        };
        let permitted = |ip: Ipv4Addr| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !ip.is_link_local()
                && (1..224).contains(&ip.octets()[0])
        };
        ensure!(
            (self.mac == "auto"
                || (mac.len() == 6
                    && mac[0] & 1 == 0
                    && mac.iter().any(|v| *v != 0)
                    && self.mac
                        == mac
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<Vec<_>>()
                            .join(":")))
                && self.dns.is_none_or(permitted)
                && self.ntp.is_none_or(permitted),
            "invalid uplink policy"
        );
        Ok(())
    }
}

#[cfg(any(test, target_os = "linux"))]
fn config_file(path: &std::path::Path, bytes: &[u8], owner: u32) -> Result<()> {
    use std::{
        fs,
        io::Write,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing network directory"))?;
    let dir = parent.symlink_metadata()?;
    ensure!(
        dir.is_dir()
            && dir.uid() == owner
            && dir.mode() & 0o022 == 0
            && parent.canonicalize()? == parent,
        "unsafe network directory"
    );
    if !path.try_exists()? {
        let mut f = tempfile::NamedTempFile::new_in(parent)?;
        f.write_all(bytes)?;
        f.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
        f.as_file().sync_all()?;
        f.persist_noclobber(path)?;
    }
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_file()
            && md.nlink() == 1
            && md.uid() == owner
            && md.mode() & 0o7777 == 0o644
            && md.len() == bytes.len() as u64
            && fs::read(path)? == bytes,
        "conflicting network input"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs,
        process::{Command, Stdio},
        time::Duration,
    };

    const GATE: &str = "/run/actrium/network-authorized";
    const CONFIG: &str = "/run/systemd/network/05-actrium.network";
    const CLOCK: &str = "/run/systemd/timesyncd.conf.d/90-actrium.conf";

    fn command(exe: &str, args: &[&str]) -> Result<Vec<u8>> {
        let out = Command::new("/usr/bin/timeout")
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/usr/sbin")
            .args(["-k", "2", "25", exe])
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        ensure!(
            out.status.success() && out.stdout.len() <= 4096,
            "network operation failed"
        );
        Ok(out.stdout)
    }

    fn card(mac: &str) -> Result<(String, u32)> {
        let mut found = None;
        for entry in fs::read_dir("/sys/class/net")? {
            let entry = entry?;
            let path = entry.path();
            if path.join("device").try_exists()?
                && fs::read_to_string(path.join("address"))?.trim() == mac
            {
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("unsupported uplink name"))?;
                let index = fs::read_to_string(path.join("ifindex"))?
                    .trim()
                    .parse::<u32>()?;
                ensure!(
                    found.is_none()
                        && index > 1
                        && name.len() < 16
                        && !name.starts_with('-')
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
                    "ambiguous network device"
                );
                found = Some((name, index));
            }
        }
        found.ok_or_else(|| anyhow::anyhow!("missing uplink"))
    }

    fn write(path: &str, value: &str) -> Result<()> {
        super::config_file(std::path::Path::new(path), value.as_bytes(), 0)
    }

    // Only the selected interface belongs to this enrollment. Check its kernel
    // index and address again before lowering the link. Stopping networkd by
    // itself does not release addresses or terminate existing connections.
    pub fn close() -> Result<()> {
        if !std::path::Path::new(GATE).try_exists()? {
            return Ok(());
        }
        let record = fs::read_to_string(GATE)?;
        let (mac, idx) = record
            .trim_end()
            .split_once(' ')
            .ok_or_else(|| anyhow::anyhow!("invalid uplink record"))?;
        let (name, observed) = card(mac)?;
        ensure!(idx == observed.to_string(), "uplink changed");
        // Revoke the gate before asking systemd to stop the units.
        fs::rename(GATE, format!("{GATE}.closing"))?;
        let stopped = command(
            "/usr/bin/systemctl",
            &[
                "stop",
                "systemd-networkd.socket",
                "systemd-networkd.service",
                "systemd-timesyncd.service",
                "systemd-resolved.service",
            ],
        );
        ensure!(card(mac)? == (name.clone(), observed), "uplink replaced");
        let ip = "/usr/bin/ip";
        command(ip, &["link", "set", "dev", &name, "down"])?;
        command(ip, &["address", "flush", "dev", &name])?;
        let flags = fs::read_to_string(format!("/sys/class/net/{name}/flags"))?;
        ensure!(
            u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)? & 1 == 0
                && command(ip, &["-o", "address", "show", "dev", &name])?.is_empty()
                && command(ip, &["-4", "route", "show", "dev", &name])?.is_empty()
                && command(ip, &["-6", "route", "show", "dev", &name])?.is_empty()
                && card(mac)? == (name, observed),
            "uplink cleanup incomplete"
        );
        stopped?;
        fs::remove_file(format!("{GATE}.closing"))?;
        Ok(())
    }

    impl Network {
        pub fn connect(&self) -> Result<()> {
            self.validate()?;
            if self.mac == "auto" {
                let mut address = None;
                for item in fs::read_dir("/sys/class/net")? {
                    let path = item?.path();
                    if path.join("device").try_exists()? {
                        ensure!(address.is_none(), "ambiguous uplink");
                        address = Some(fs::read_to_string(path.join("address"))?.trim().to_owned());
                    }
                }
                let mac = address.ok_or_else(|| anyhow::anyhow!("missing interface"))?;
                ensure!(mac != "auto", "invalid interface");
                return Network {
                    mac,
                    dns: self.dns,
                    ntp: self.ntp,
                }
                .connect();
            }
            let (_, index) = card(&self.mac)?;
            let (network, clock) = self.units();
            write(CONFIG, &network)?;
            write(CLOCK, &clock)?;
            write(GATE, &format!("{} {index}\n", self.mac))?;
            command(
                "/usr/bin/systemctl",
                &[
                    "start",
                    "systemd-networkd.service",
                    "systemd-resolved.service",
                    "systemd-timesyncd.service",
                ],
            )?;
            for _ in 0..60 {
                if command(
                    "/usr/bin/timedatectl",
                    &["show", "--property=NTPSynchronized", "--value"],
                )? == b"yes\n"
                {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            anyhow::bail!("time synchronization unavailable")
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::close;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identical_config_retries_without_replacing_anything() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, symlink};
        let d = tempfile::tempdir()?;
        let dir = d.path().canonicalize()?;
        let owner = dir.metadata()?.uid();
        let path = dir.join("test.network");
        config_file(&path, b"one", owner)?;
        let ino = path.metadata()?.ino();
        config_file(&path, b"one", owner)?;
        assert!(config_file(&path, b"two", owner).is_err());
        assert_eq!(path.metadata()?.ino(), ino);
        let link = dir.join("alias.network");
        symlink(&path, &link)?;
        assert!(config_file(&link, b"one", owner).is_err());
        assert_eq!(std::fs::read(&path)?, b"one");
        Ok(())
    }
    #[test]
    fn only_explicit_unicast_addresses_are_allowed() {
        let mut n = Network {
            mac: "02:00:00:00:00:01".into(),
            dns: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ntp: Some(Ipv4Addr::new(192, 0, 2, 2)),
        };
        n.validate().unwrap();
        assert!(n.units().0.contains("UseDNS=no\nUseNTP=no"));
        n.dns = None;
        n.ntp = None;
        assert!(n.units().0.contains("UseDNS=yes\nUseNTP=yes"));
        for bad in [
            "FF:FF:FF:FF:FF:FF",
            "03:00:00:00:00:01",
            "02:00:00:00:00:01\n",
            "2:0:0:0:0:1",
            "00:00:00:00:00:00",
        ] {
            n.mac = bad.into();
            assert!(n.validate().is_err());
        }
        n.mac = "02:00:00:00:00:01".into();
        for bad in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            n.ntp = Some(bad);
            assert!(n.validate().is_err());
        }
    }
}
