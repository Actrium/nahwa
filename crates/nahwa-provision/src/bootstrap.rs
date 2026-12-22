//! Select exactly one signed input. Metadata is data, never an executable script.
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

pub trait BootstrapProvider {
    fn load(&self) -> Result<Option<Vec<u8>>>;
}

pub enum Input {
    Seed(Vec<u8>),
    Registration(Vec<u8>),
    Recovery(Vec<u8>),
    Fresh(Vec<u8>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    payload: String,
}

fn unpack(bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        !bytes.is_empty() && bytes.len().div_ceil(3) * 4 <= 32768,
        "oversized user data"
    );
    let data: Envelope = serde_json::from_slice(bytes)?;
    ensure!(
        data.format == "actrium.bootstrap/1" && serde_json::to_vec(&data)? == bytes,
        "unsupported user data"
    );
    let mut frame = STANDARD.decode(&data.payload)?;
    ensure!(
        frame.len() >= 152
            && frame.len() <= crate::seed::BYTES
            && STANDARD.encode(&frame) == data.payload,
        "invalid frame"
    );
    let delegation = u32::from_le_bytes(frame[16..20].try_into()?) as u64;
    let seed = u32::from_le_bytes(frame[20..24].try_into()?) as u64;
    ensure!(
        frame.len() as u64 == 152 + delegation + seed,
        "invalid compact length"
    );
    frame.resize(crate::seed::BYTES, 0);
    Ok(frame)
}

pub fn select(
    disk: &impl BootstrapProvider,
    metadata: &impl BootstrapProvider,
) -> Result<Option<Input>> {
    eprintln!("ACTRIUM_USER_DATA stage=config-disk");
    let drive = disk.load()?;
    eprintln!(
        "ACTRIUM_USER_DATA stage=metadata disk_present={}",
        drive.is_some()
    );
    let data = metadata.load()?;
    eprintln!(
        "ACTRIUM_USER_DATA stage=selection metadata_present={}",
        data.is_some()
    );
    match (drive, data) {
        (Some(_), Some(_)) => anyhow::bail!("conflicting boot sources"),
        (Some(v), None) => Ok(Some(Input::Seed(v))),
        (None, Some(v)) if v.iter().all(u8::is_ascii_whitespace) => Ok(None),
        (None, Some(v)) => {
            if v.len() <= crate::registration::MAX_REGISTRATION_BYTES
                && serde_json::from_slice::<serde_json::Value>(&v)
                    .is_ok_and(|obj| obj["format"] == crate::fresh::INPUT_FORMAT)
            {
                return Ok(Some(Input::Fresh(v)));
            }
            if v.len() <= crate::registration::MAX_REGISTRATION_BYTES
                && serde_json::from_slice::<serde_json::Value>(&v)
                    .is_ok_and(|obj| obj["format"] == crate::registration::FORMAT)
            {
                return Ok(Some(Input::Registration(v)));
            }
            if v.len() <= crate::registration::MAX_REGISTRATION_BYTES
                && serde_json::from_slice::<serde_json::Value>(&v)
                    .is_ok_and(|obj| obj["format"] == "actrium.pool-resume/1")
            {
                return Ok(Some(Input::Recovery(v)));
            }
            unpack(&v).map(Input::Seed).map(Some).inspect_err(|_| {
                eprintln!("ACTRIUM_USER_DATA rejected=unsupported-or-invalid-input");
            })
        }
        (None, None) => Ok(None),
    }
}

#[cfg(target_os = "linux")]
pub struct ConfigDriveProvider;
#[cfg(target_os = "linux")]
impl BootstrapProvider for ConfigDriveProvider {
    fn load(&self) -> Result<Option<Vec<u8>>> {
        crate::boot::config()
    }
}
#[cfg(target_os = "linux")]
pub struct MetadataProvider;
#[cfg(target_os = "linux")]
impl BootstrapProvider for MetadataProvider {
    fn load(&self) -> Result<Option<Vec<u8>>> {
        // Only the measured build can supply these protocol constants.
        let profile = (
            option_env!("ACTRIUM_IMDS_IPV4"),
            option_env!("ACTRIUM_IMDS_TTL_HEADER"),
            option_env!("ACTRIUM_IMDS_TOKEN_HEADER"),
        );
        if profile == (None, None, None) {
            return Ok(None);
        }
        let (Some(addr), Some(ttl), Some(token)) = profile else {
            anyhow::bail!("incomplete metadata profile")
        };
        let count = std::fs::read_dir("/sys/class/net")?.try_fold(0usize, |n, e| {
            Ok::<_, std::io::Error>(n + usize::from(e?.path().join("device").try_exists()?))
        })?;
        eprintln!("ACTRIUM_USER_DATA stage=interface count={count}");
        if count == 0 {
            return Ok(None);
        }
        ensure!(count == 1, "ambiguous metadata interface");
        let ip = addr.parse()?;
        crate::bootstrap_net::with_uplink(ip, || crate::metadata::fetch(ip, ttl, token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture(Option<Vec<u8>>);
    impl BootstrapProvider for Fixture {
        fn load(&self) -> Result<Option<Vec<u8>>> {
            Ok(self.0.clone())
        }
    }
    #[test]
    fn reject_conflicting_or_ambiguous_inputs() -> Result<()> {
        let empty = Fixture(None);
        let disk = Fixture(Some(vec![0; 32]));
        assert!(select(&empty, &empty)?.is_none());
        assert!(select(&empty, &Fixture(Some(b"  \n".to_vec())))?.is_none());
        let unsigned = Fixture(Some(
            br#"{"asp":"https://example.invalid","invitation":"invalid"}"#.to_vec(),
        ));
        assert!(select(&empty, &unsigned).is_err());
        assert!(select(&disk, &disk).is_err());
        assert!(select(&empty, &disk).is_err());
        let resume = br#"{"format":"actrium.pool-resume/1","reset_data":false}"#;
        let Some(Input::Recovery(raw)) = select(&empty, &Fixture(Some(resume.to_vec())))? else {
            anyhow::bail!("recovery frame missing");
        };
        assert_eq!(raw, resume);
        let registration =
            br#"{"format":"actrium.pool-registration/1","payload":"signed-body","signature":"signature"}"#;
        let only = Fixture(Some(registration.to_vec()));
        let Some(Input::Registration(raw)) = select(&empty, &only)? else {
            anyhow::bail!("registration frame missing");
        };
        assert_eq!(raw, registration);
        assert!(select(&disk, &only).is_err());
        let mut frame = vec![0; 154];
        frame[16] = 1;
        frame[20] = 1;
        let encode = |f: &[u8]| {
            serde_json::to_vec(&Envelope {
                format: "actrium.bootstrap/1".into(),
                payload: STANDARD.encode(f),
            })
            .unwrap()
        };
        let mut encoded = encode(&frame);
        let Some(Input::Seed(data)) = select(&empty, &Fixture(Some(encoded.clone())))? else {
            anyhow::bail!("signed seed missing");
        };
        assert_eq!(&data[..154], frame);
        assert_eq!(data.len(), crate::seed::BYTES);
        encoded.push(b'\n');
        assert!(unpack(&encoded).is_err());
        frame.push(0);
        assert!(unpack(&encode(&frame)).is_err());
        assert!(crate::metadata::fetch(std::net::Ipv4Addr::UNSPECIFIED, "", "").is_err());
        Ok(())
    }
}
