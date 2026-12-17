//! Administrator-approved workload constraints, bound by the signed host inventory.
use actr_protocol::ActrType;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    pub service: String,
    /// Host ACL restriction. Must match the signed Realm's exact Front type.
    pub caller_type: String,
    /// Absolute path to the only executable allowed inside the private app directory.
    pub entry: String,
    pub runtime_dir: String,
    pub oci: String,
    pub contract: String,
    pub index: String,
    pub model_prefix: String,
    pub runtime: String,
    /// An explicit subset of the unary RPCs in the authenticated contract.
    pub routes: Vec<String>,
}

pub(crate) fn component(s: &str) -> bool {
    (1..=160).contains(&s.len())
        && !matches!(s, "." | "..")
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn path(s: &str) -> bool {
    s.len() <= 512 && s.split('/').all(component)
}
impl Workload {
    pub fn validate(&self) -> Result<()> {
        for name in [&self.service, &self.caller_type] {
            let ty = ActrType::from_string_repr(name)?;
            ty.validate()?;
            ensure!(
                !name.contains('*') && ty.to_string_repr() == *name,
                "invalid Actor Type"
            );
        }
        ensure!(
            self.runtime_dir
                .strip_prefix("/opt/")
                .is_some_and(component)
                && self.service != self.caller_type
                && self.entry.strip_prefix("/app/").is_some_and(component)
                && path(&self.oci)
                && self.oci.ends_with(".tar")
                && path(&self.contract)
                && self.contract.ends_with(".proto")
                && path(&self.index)
                && path(&self.runtime)
                && self.runtime.ends_with(".squashfs")
                && self.model_prefix.strip_suffix('/').is_some_and(path),
            "invalid workload path allowance"
        );
        let paths = [&self.oci, &self.contract, &self.index, &self.runtime];
        ensure!(
            paths.iter().collect::<BTreeSet<_>>().len() == paths.len()
                && paths.iter().all(|p| !p.starts_with(&self.model_prefix)
                    && !self.model_prefix.starts_with(&format!("{p}/"))),
            "overlapping resource paths"
        );
        ensure!(
            (1..=128).contains(&self.routes.len())
                && self.routes.iter().collect::<BTreeSet<_>>().len() == self.routes.len()
                && self.routes.iter().all(|r| r.len() <= 512
                    && r.contains('.')
                    && r.split('.').all(|s| !s.is_empty()
                        && !s.as_bytes()[0].is_ascii_digit()
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))),
            "invalid permitted routes"
        );
        Ok(())
    }
}
