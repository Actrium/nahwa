//! Derive the embedded service identity from the locked SDK at compile time.
use std::{env, fs, path::Path};

fn field(file: &Path, key: &str) -> String {
    println!("cargo:rerun-if-changed={}", file.display());
    let text = fs::read_to_string(file).expect("missing SDK or image contract");
    let prefix = format!("{key} = \"");
    text.lines()
        .find_map(|line| line.strip_prefix(&prefix)?.strip_suffix('"'))
        .expect("missing version field")
        .to_owned()
}

fn main() {
    if env::var_os("CARGO_FEATURE_RUNTIME").is_none() {
        return;
    }
    let root = Path::new("../..");
    let rev = field(
        &root.join("images/actrium-os/runtime.toml"),
        "actrium_revision",
    );
    let hyper = field(
        &root.join(".local/actrium/crates/actr-hyper/Cargo.toml"),
        "version",
    );
    assert!(
        rev.len() == 40
            && rev
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert!(hyper.split('.').count() == 3 && hyper.split('.').all(|p| p.parse::<u32>().is_ok()));
    // The source verifier checks the actual Git commit and clean working tree.
    // Reuse the same value in the read-only identity marker and the version CLI.
    println!("cargo:rustc-env=ACTR_SDK_REVISION={rev}");
    println!("cargo:rustc-env=ACTR_HYPER_VERSION={hyper}");
}
