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
    assert!(
        rev.len() == 40
            && rev
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    let lock_path = root.join("Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock_path.display());
    let text = fs::read_to_string(lock_path).expect("missing Cargo lockfile");
    let lock: toml::Value =
        toml::from_str(&text).unwrap_or_else(|_| panic!("invalid Cargo lockfile"));
    let mut packages = lock["package"]
        .as_array()
        .expect("missing locked Cargo packages")
        .iter()
        .filter(|package| package["name"].as_str() == Some("actr-hyper"));
    let package = packages.next().expect("missing locked Actrium Hyper");
    assert!(packages.next().is_none(), "ambiguous locked Actrium Hyper");
    let source = format!("git+https://github.com/Actrium/actrium.git?rev={rev}#{rev}");
    assert_eq!(package["source"].as_str(), Some(source.as_str()));
    let hyper = package["version"].as_str().expect("missing Hyper version");
    assert_eq!(
        hyper,
        field(
            &root.join("images/actrium-os/runtime.toml"),
            "hyper_version"
        )
    );
    assert!(hyper.split('.').count() == 3 && hyper.split('.').all(|p| p.parse::<u32>().is_ok()));
    // Use the matching image and Cargo lock identity for the read-only marker.
    println!("cargo:rustc-env=ACTR_SDK_REVISION={rev}");
    println!("cargo:rustc-env=ACTR_HYPER_VERSION={hyper}");
}
