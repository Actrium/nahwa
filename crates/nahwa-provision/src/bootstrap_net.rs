//! One isolated metadata exchange before enrollment. DHCP supplies the
//! temporary source and next hop only. The image supplies the destination.
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::Write,
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

#[derive(PartialEq, Eq)]
struct Card {
    name: String,
    mac: String,
    index: u32,
}

fn card(links: &[Value], up: bool) -> Result<Card> {
    let mut found = None;
    for link in links {
        let name = link["ifname"].as_str().context("missing link name")?;
        if name == "lo" && link["link_type"] == "loopback" {
            continue;
        }
        let index = u32::try_from(
            link["ifindex"]
                .as_u64()
                .context("missing interface index")?,
        )?;
        let mac = link["address"].as_str().context("missing link identity")?;
        let bytes = mac
            .split(':')
            .map(|v| u8::from_str_radix(v, 16))
            .collect::<Result<Vec<_>, _>>()?;
        let flags = link["flags"].as_array().context("missing link flags")?;
        ensure!(
            found.is_none()
                && index > 1
                && link["link_type"] == "ether"
                && link["master"].is_null()
                && flags.iter().any(|v| v == "UP") == up
                && (1..16).contains(&name.len())
                && !name.starts_with(['-', '.'])
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                && bytes.len() == 6
                && bytes[0] & 1 == 0
                && bytes.iter().any(|&b| b != 0)
                && bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
                    == mac,
            "unexpected or occupied bootstrap interface"
        );
        found = Some(Card {
            name: name.to_owned(),
            mac: mac.to_owned(),
            index,
        });
    }
    found.context("no bootstrap interface")
}

impl Card {
    fn config(&self) -> String {
        // Never consult this DHCP route table. Stop networkd before opening
        // the metadata route, so a renewal cannot widen the address scope.
        format!(
            "[Match]\nName={}\nMACAddress={}\n\
            [Network]\nDHCP=ipv4\nIPv6AcceptRA=no\nLinkLocalAddressing=no\n\
            LLMNR=no\nMulticastDNS=no\nDNSDefaultRoute=no\nLLDP=no\n\
            [DHCPv4]\nClientIdentifier=mac\nSendHostname=no\nUseHostname=no\n\
            UseDNS=no\nUseNTP=no\nUseDomains=no\nUseSIP=no\nUseMTU=no\n\
            UseTimezone=no\nUse6RD=no\nUseCaptivePortal=no\nUseRoutes=no\n\
            UseGateway=no\nRouteTable=42001\nRequestOptions=3\nSendRelease=no\n",
            self.name, self.mac
        )
    }
}

fn unicast(ip: Ipv4Addr) -> bool {
    (1..224).contains(&ip.octets()[0]) && !ip.is_loopback()
}

struct Lease {
    source: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    endpoint: Ipv4Addr,
}

fn lease(text: &str, address: &Value, endpoint: Ipv4Addr) -> Result<Lease> {
    let value = |key: &str| -> Result<Ipv4Addr> {
        let mut fields = text
            .lines()
            .filter_map(|l| l.split_once('='))
            .filter(|(k, _)| *k == key);
        let (_, ip) = fields.next().context("missing DHCP field")?;
        ensure!(fields.next().is_none(), "ambiguous DHCP field");
        Ok(ip.parse()?)
    };
    let source = value("ADDRESS")?;
    let mask = value("NETMASK")?.to_bits();
    let prefix = mask.leading_ones();
    let local = |ip: Ipv4Addr| (ip.to_bits() ^ source.to_bits()) & mask == 0;
    let host = |ip: Ipv4Addr| {
        let suffix = ip.to_bits() & !mask;
        prefix >= 31 || (suffix != 0 && suffix != !mask)
    };
    ensure!(
        prefix > 0
            && mask == u32::MAX << (32 - prefix)
            && unicast(source)
            && host(source)
            && source != endpoint
            && unicast(endpoint)
            && address["family"] == "inet"
            && address["local"] == source.to_string()
            && address["prefixlen"] == prefix
            && address["valid_life_time"].as_u64().is_some_and(|s| s >= 60),
        "stale or inconsistent DHCP lease"
    );
    let gateway = if local(endpoint) {
        ensure!(host(endpoint), "invalid local destination");
        None
    } else {
        let router = value("ROUTER")?;
        ensure!(
            unicast(router)
                && router != source
                && router != endpoint
                && (prefix == 32 || local(router))
                && host(router),
            "invalid next hop"
        );
        Some(router)
    };
    Ok(Lease {
        source,
        gateway,
        endpoint,
    })
}

// Kernel-local loopback destinations are the only preexisting routes allowed.
// The temporary address contributes one local route and one unicast host route.
fn routes(rows: &[Value], nic: &Card, grant: Option<&Lease>) -> Result<()> {
    let (mut source, mut target) = (false, false);
    for row in rows {
        if row["dev"] == "lo" && row["table"] == "local" {
            let dst = row["dst"].as_str().context("missing local destination")?;
            let ip: std::net::IpAddr = dst.split('/').next().unwrap_or_default().parse()?;
            ensure!(
                ip.is_loopback() || (row["type"] == "multicast" && ip.is_multicast()),
                "non-loopback local route"
            );
            continue;
        }
        let route = grant.context("unexpected preexisting route")?;
        ensure!(
            row["dev"] == nic.name && row["nexthops"].is_null() && row["encap"].is_null(),
            "unexpected metadata path"
        );
        if row["table"] == "local" {
            ensure!(
                !source && row["type"] == "local" && row["dst"] == route.source.to_string(),
                "unexpected local route"
            );
            source = true;
        } else {
            ensure!(
                !target
                    && (row["table"].is_null() || row["table"] == "main")
                    && (row["type"].is_null() || row["type"] == "unicast")
                    && row["dst"] == route.endpoint.to_string()
                    && row["prefsrc"] == route.source.to_string()
                    && row["gateway"] == serde_json::to_value(route.gateway)?,
                "unexpected metadata destination"
            );
            target = true;
        }
    }
    ensure!(
        source == grant.is_some() && target == grant.is_some(),
        "incomplete metadata routes"
    );
    Ok(())
}

// Do not reuse a stale boot gate, overwrite a local network file, or remove
// another owner's replacement on cleanup.
struct Input<'a> {
    path: &'a Path,
    file: File,
    live: bool,
}

impl<'a> Input<'a> {
    fn install(path: &'a Path, bytes: &[u8], owner: u32) -> Result<Self> {
        let dir = path.parent().context("missing input directory")?;
        let m = dir.symlink_metadata()?;
        ensure!(
            m.is_dir() && m.uid() == owner && m.mode() & 0o022 == 0 && dir.canonicalize()? == dir,
            "untrusted bootstrap directory"
        );
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(bytes)?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
        let file = tmp.persist_noclobber(path)?;
        Ok(Self {
            path,
            file,
            live: true,
        })
    }

    fn remove(&mut self) -> Result<()> {
        if self.live {
            let file = self.file.metadata()?;
            let m = self.path.symlink_metadata()?;
            ensure!(
                m.is_file() && m.nlink() == 1 && m.dev() == file.dev() && m.ino() == file.ino(),
                "bootstrap input replaced"
            );
            fs::remove_file(self.path)?;
            self.live = false;
        }
        Ok(())
    }
}

impl Drop for Input<'_> {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

#[cfg(target_os = "linux")]
pub(super) fn with_uplink<T>(endpoint: Ipv4Addr, request: impl FnOnce() -> Result<T>) -> Result<T> {
    linux::run(endpoint, request)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        io::Read,
        os::unix::fs::OpenOptionsExt,
        process::{Command, Output, Stdio},
        time::{Duration, Instant},
    };

    const GATE: &str = "/run/actrium/network-authorized";
    const PROFILE: &str = "/run/systemd/network/06-actrium-bootstrap.network";
    const IP: &str = "/usr/bin/ip";
    const SYSTEMCTL: &str = "/usr/bin/systemctl";

    fn execute(tool: &str, args: &[&str]) -> Result<Output> {
        let out = Command::new("/usr/bin/timeout")
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/usr/sbin")
            .args(["-k", "2", if tool == SYSTEMCTL { "45" } else { "5" }, tool])
            .args(args)
            .stdin(Stdio::null())
            .output()?;
        ensure!(
            out.stdout.len() <= 65536 && out.stderr.len() <= 4096,
            "unexpected network response"
        );
        Ok(out)
    }

    fn command(tool: &str, args: &[&str]) -> Result<Vec<u8>> {
        let out = execute(tool, args)?;
        ensure!(out.status.success(), "bootstrap network command failed");
        Ok(out.stdout)
    }

    fn ip(args: &[&str]) -> Result<Vec<Value>> {
        Ok(serde_json::from_slice(&command(IP, args)?)?)
    }

    fn stopped() -> Result<()> {
        let states = command(
            SYSTEMCTL,
            &[
                "show",
                "-p",
                "ActiveState",
                "--value",
                "systemd-networkd.service",
                "systemd-networkd.socket",
                "systemd-resolved.service",
                "systemd-timesyncd.service",
            ],
        )?;
        ensure!(
            std::str::from_utf8(&states)?
                .split_ascii_whitespace()
                .eq(["inactive"; 4]),
            "network services already running"
        );
        Ok(())
    }

    fn idle(nic: &Card) -> Result<()> {
        ensure!(
            command(IP, &["-o", "address", "show", "dev", &nic.name])?.is_empty(),
            "preexisting network configuration"
        );
        for family in ["-4", "-6"] {
            routes(
                &ip(&["-j", family, "route", "show", "table", "all"])?,
                nic,
                None,
            )?;
        }
        Ok(())
    }

    fn rules() -> Result<()> {
        // An extra policy rule could make networkd's temporary table active.
        let rows = ip(&["-j", "-4", "rule", "show"])?;
        ensure!(
            rows.len() == 3
                && rows
                    .iter()
                    .zip(["local", "main", "default"])
                    .all(|(row, table)| row["table"] == table && row["src"] == "all"),
            "unexpected bootstrap routing policy"
        );
        Ok(())
    }

    fn absent(path: &str) -> bool {
        matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    }

    struct Uplink {
        nic: Card,
        profile: Input<'static>,
        gate: Input<'static>,
        restore_ipv6: bool,
        armed: bool,
    }

    impl Uplink {
        fn new() -> Result<Self> {
            ensure!(
                rustix::process::geteuid().is_root()
                    && absent(GATE)
                    && absent("/run/actrium/network-authorized.closing")
                    && fs::read_dir("/run/systemd/network")?.next().is_none(),
                "bootstrap conflicts with an authorized network"
            );
            stopped()?;
            let nic = card(&ip(&["-j", "link", "show"])?, false)?;
            ensure!(
                Path::new(&format!("/sys/class/net/{}/device", nic.name)).try_exists()?,
                "bootstrap requires a physical interface"
            );
            idle(&nic)?;
            rules()?;
            let profile = Input::install(Path::new(PROFILE), nic.config().as_bytes(), 0)?;
            let gate = Input::install(
                Path::new(GATE),
                format!("{} {}\n", nic.mac, nic.index).as_bytes(),
                0,
            )?;
            // An up Ethernet link automatically joins the IPv6 multicast
            // route even with link-local addressing and RA disabled.
            // Keep the bootstrap NIC IPv4-only until it is down again.
            let sysctl = format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", nic.name);
            let restore_ipv6 = match fs::read_to_string(&sysctl)?.trim() {
                "0" => {
                    fs::write(&sysctl, b"1\n")?;
                    true
                }
                "1" => false,
                _ => anyhow::bail!("unrecognized IPv6 interface state"),
            };
            Ok(Self {
                restore_ipv6,
                nic,
                profile,
                gate,
                armed: true,
            })
        }

        fn acquire(&self, endpoint: Ipv4Addr) -> Result<Lease> {
            let file = format!("/run/systemd/netif/leases/{}", self.nic.index);
            ensure!(absent(&file), "stale DHCP state");
            command(SYSTEMCTL, &["start", "systemd-networkd.service"])?;
            let limit = Instant::now() + Duration::from_secs(20);
            loop {
                ensure!(Instant::now() < limit, "bootstrap DHCP timeout");
                if !absent(&file) {
                    let rows = ip(&["-j", "-4", "address", "show", "dev", &self.nic.name])?;
                    if let [link] = rows.as_slice()
                        && let Some([addr]) = link["addr_info"].as_array().map(Vec::as_slice)
                    {
                        let f = File::options()
                            .read(true)
                            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                            .open(&file)?;
                        let md = f.metadata()?;
                        ensure!(
                            md.is_file()
                                && md.nlink() == 1
                                && md.mode() & 0o022 == 0
                                && (1..=65536).contains(&md.len())
                                && Path::new(&file).canonicalize()? == Path::new(&file),
                            "untrusted DHCP record"
                        );
                        let mut data = String::new();
                        f.take(65537).read_to_string(&mut data)?;
                        ensure!(data.len() == md.len() as usize, "unstable DHCP state");
                        rules()?;
                        ensure!(
                            command(IP, &["-4", "route", "show", "table", "main"])?.is_empty()
                                && command(IP, &["-6", "route", "show", "dev", &self.nic.name])?
                                    .is_empty(),
                            "DHCP assigned external routes"
                        );
                        return lease(&data, addr, endpoint);
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }

        fn stop_dhcp(&mut self) -> Result<()> {
            if !self.profile.live {
                return Ok(());
            }
            self.gate.remove()?;
            command(
                SYSTEMCTL,
                &[
                    "stop",
                    "systemd-networkd.socket",
                    "systemd-networkd.service",
                ],
            )?;
            stopped()?;
            self.profile.remove()
        }

        fn same_interface(&self) -> Result<()> {
            let sys = Path::new("/sys/class/net").join(&self.nic.name);
            ensure!(
                sys.join("device").try_exists()?
                    && fs::read_to_string(sys.join("ifindex"))?.trim()
                        == self.nic.index.to_string()
                    && fs::read_to_string(sys.join("address"))?.trim() == self.nic.mac,
                "bootstrap interface replaced"
            );
            Ok(())
        }

        fn clear(&self, lower: bool) -> Result<()> {
            self.same_interface()?;
            let name = &self.nic.name;
            let down = lower.then(|| command(IP, &["link", "set", "dev", name, "down"]));
            let addr = command(IP, &["address", "flush", "dev", name]);
            let routes = command(IP, &["-4", "route", "flush", "table", "all", "dev", name]);
            down.transpose()?;
            addr?;
            routes?;
            idle(&self.nic)?;
            ensure!(
                card(&ip(&["-j", "link", "show"])?, !lower)? == self.nic,
                "bootstrap interface state changed"
            );
            Ok(())
        }

        fn restrict(&mut self, lease: &Lease) -> Result<()> {
            self.stop_dhcp()?;
            self.same_interface()?;
            fs::write(
                format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", self.nic.name),
                b"1\n",
            )?;
            self.clear(false)?;
            let name = &self.nic.name;
            let source = lease.source.to_string();
            // The caller bounds its TCP exchange to eight seconds. Limit
            // address lifetime in the kernel even if the process is killed.
            command(
                IP,
                &[
                    "-4",
                    "address",
                    "add",
                    &format!("{source}/32"),
                    "dev",
                    name,
                    "noprefixroute",
                    "valid_lft",
                    "60",
                    "preferred_lft",
                    "60",
                ],
            )?;
            let dst = format!("{}/32", lease.endpoint);
            let mut args = vec!["-4", "route", "add", &dst, "dev", name, "src", &source];
            let gateway;
            if let Some(hop) = lease.gateway {
                gateway = hop.to_string();
                args.extend(["via", &gateway, "onlink"]);
            }
            command(IP, &args)?;
            self.verify(lease)
        }

        fn verify(&self, lease: &Lease) -> Result<()> {
            self.same_interface()?;
            ensure!(
                card(&ip(&["-j", "link", "show"])?, true)? == self.nic,
                "network topology changed"
            );
            rules()?;
            routes(
                &ip(&["-j", "-4", "route", "show", "table", "all"])?,
                &self.nic,
                Some(lease),
            )?;
            routes(
                &ip(&["-j", "-6", "route", "show", "table", "all"])?,
                &self.nic,
                None,
            )?;
            let dst = lease.endpoint.to_string();
            let selected = ip(&["-j", "-4", "route", "get", &dst])?;
            ensure!(
                selected.len() == 1
                    && selected[0]["dev"] == self.nic.name
                    && selected[0]["dst"] == dst
                    && selected[0]["prefsrc"] == lease.source.to_string(),
                "metadata route not selected"
            );
            // Local FIB lookup only. No probe packets leave this machine.
            let mut other = Ipv4Addr::from_bits(lease.endpoint.to_bits() ^ 1);
            if other == lease.source {
                other = Ipv4Addr::from_bits(lease.endpoint.to_bits() ^ 2);
            }
            let other = other.to_string();
            let probe = execute(IP, &["-4", "route", "get", &other])?;
            ensure!(
                probe.status.code() == Some(2)
                    && probe.stderr == b"RTNETLINK answers: Network is unreachable\n",
                "another destination is reachable"
            );
            Ok(())
        }

        fn close(&mut self) -> Result<()> {
            let stopped = self.stop_dhcp();
            let cleared = self.clear(true);
            stopped?;
            cleared?;
            if self.restore_ipv6 {
                self.same_interface()?;
                fs::write(
                    format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", self.nic.name),
                    b"0\n",
                )?;
                self.restore_ipv6 = false;
            }
            self.armed = false;
            Ok(())
        }
    }

    impl Drop for Uplink {
        fn drop(&mut self) {
            if self.armed {
                let _ = self.close();
            }
        }
    }

    pub(super) fn run<T>(endpoint: Ipv4Addr, request: impl FnOnce() -> Result<T>) -> Result<T> {
        ensure!(unicast(endpoint), "invalid metadata destination");
        eprintln!("ACTRIUM_USER_DATA stage=initial-link");
        let mut uplink = Uplink::new()?;
        let result: Result<T> = (|| {
            eprintln!("ACTRIUM_USER_DATA stage=dhcp");
            let lease = uplink.acquire(endpoint)?;
            eprintln!("ACTRIUM_USER_DATA stage=restrict");
            uplink.restrict(&lease)?;
            eprintln!("ACTRIUM_USER_DATA stage=exchange");
            let answer = request()?;
            eprintln!("ACTRIUM_USER_DATA stage=recheck");
            uplink.verify(&lease)?;
            Ok(answer)
        })();
        if let Err(ref error) = result {
            let category = match error.to_string().as_str() {
                "unexpected preexisting route" => "route-present",
                "bootstrap network command failed" => "network-command",
                "metadata request refused" => "http-refused",
                "unexpected metadata protocol" => "http-protocol",
                "invalid metadata header" => "header",
                "unsupported metadata response" => "response-framing",
                "unexpected metadata connection" => "connection-header",
                "incomplete metadata response" => "length",
                "metadata token unavailable" => "token-unavailable",
                "bootstrap DHCP timeout" => "dhcp-timeout",
                "DHCP assigned external routes" => "dhcp-routes",
                "stale or inconsistent DHCP lease" => "lease",
                "empty metadata response" => "empty-response",
                _ => "other",
            };
            eprintln!("ACTRIUM_USER_DATA result=failed category={category}");
        }
        eprintln!("ACTRIUM_USER_DATA stage=cleanup");
        uplink.close()?;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn nic() -> Result<Card> {
        card(
            &[
                json!({"ifname":"test0","ifindex":3,"link_type":"ether","flags":["BROADCAST"],
            "address":"02:00:00:00:00:01"}),
            ],
            false,
        )
    }

    #[test]
    fn only_one_idle_ethernet_card_can_bootstrap() -> Result<()> {
        let mut one = json!({"ifname":"test0","ifindex":3,"link_type":"ether","flags":[],
            "address":"02:00:00:00:00:01"});
        let config = nic()?.config();
        for option in [
            "UseGateway=no",
            "UseRoutes=no",
            "UseDNS=no",
            "UseNTP=no",
            "IPv6AcceptRA=no",
            "LinkLocalAddressing=no",
            "UseHostname=no",
            "RouteTable=42001",
        ] {
            assert!(config.lines().any(|line| line == option));
        }
        assert!(card(&[], false).is_err());
        assert!(card(&[one.clone(), one.clone()], false).is_err());
        one["flags"] = json!(["UP"]);
        assert!(card(&[one.clone()], false).is_err());
        one["ifname"] = json!("net\n[Network]");
        assert!(card(&[one], true).is_err());
        Ok(())
    }

    #[test]
    fn direct_or_single_next_hop_only() -> Result<()> {
        let source = Ipv4Addr::new(192, 0, 2, 10);
        let router = Ipv4Addr::new(192, 0, 2, 1);
        let remote = Ipv4Addr::new(198, 51, 100, 5);
        let addr = json!({"family":"inet", "local":source, "prefixlen":24,"valid_life_time":120});
        let base = format!(
            "ADDRESS={source}\nNETMASK={}\n",
            Ipv4Addr::new(255, 255, 255, 0)
        );
        assert!(lease(&base, &addr, router)?.gateway.is_none());
        let text = format!("{base}ROUTER={router}\n");
        assert_eq!(lease(&text, &addr, remote)?.gateway, Some(router));
        for provider in [crate::cloud::Cloud::Alibaba, crate::cloud::Cloud::Aws] {
            let grant = lease(&text, &addr, provider.address())?;
            assert_eq!(grant.gateway, Some(router));
            assert_eq!(grant.endpoint, provider.address());
        }
        for invalid in [
            base.clone(),
            format!("{text}ROUTER={router}"),
            format!("{base}ROUTER={source}"),
            format!("{base}ROUTER={remote}"),
        ] {
            assert!(lease(&invalid, &addr, remote).is_err());
        }
        assert!(lease(&text, &addr, Ipv4Addr::LOCALHOST).is_err());
        let mut stale = addr;
        stale["valid_life_time"] = json!(12);
        assert!(lease(&text, &stale, remote).is_err());
        Ok(())
    }

    #[test]
    fn a_subnet_route_or_unreviewed_gateway_blocks_the_exchange() -> Result<()> {
        let nic = nic()?;
        let one = Lease {
            source: Ipv4Addr::new(192, 0, 2, 10),
            endpoint: Ipv4Addr::new(192, 0, 2, 12),
            gateway: None,
        };
        let local = json!({"table":"local","type":"local","dev":nic.name,"dst":one.source});
        let host = json!({"dev":nic.name,"dst":one.endpoint,"prefsrc":one.source});
        routes(&[], &nic, None)?;
        routes(
            &[json!({"table":"local","dev":"lo","dst":Ipv4Addr::LOCALHOST})],
            &nic,
            None,
        )?;
        assert!(
            routes(
                &[json!({"table":"local","dev":"lo","dst":"default"})],
                &nic,
                None
            )
            .is_err()
        );
        routes(&[local.clone(), host.clone()], &nic, Some(&one))?;
        assert!(routes(&[local.clone(), host.clone()], &nic, None).is_err());
        for extra in [
            host.clone(),
            json!({"dst":"default","dev":nic.name}),
            json!({"dst":format!("{}/24", one.source),"dev":nic.name}),
        ] {
            assert!(routes(&[local.clone(), host.clone(), extra], &nic, Some(&one)).is_err());
        }
        let mut changed = host;
        changed["gateway"] = json!(Ipv4Addr::new(192, 0, 2, 1));
        assert!(routes(&[local, changed], &nic, Some(&one)).is_err());
        Ok(())
    }

    #[test]
    fn temporary_inputs_neither_overwrite_nor_delete_replacements() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().canonicalize()?;
        let owner = dir.metadata()?.uid();
        let path = dir.join("gate");
        let guard = Input::install(&path, b"temporary", owner)?;
        assert!(Input::install(&path, b"other", owner).is_err());
        drop(guard);
        assert!(!path.try_exists()?);
        let mut guard = Input::install(&path, b"temporary", owner)?;
        fs::rename(&path, dir.join("moved"))?;
        fs::write(&path, b"outside")?;
        assert!(guard.remove().is_err());
        drop(guard);
        assert_eq!(fs::read(path)?, b"outside");
        Ok(())
    }
}
