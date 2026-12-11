//! Embed the release version into the binaries.
//!
//! The release workflow sets `PORTGUARD_VERSION` from the git tag
//! (`v1.2.3` -> `1.2.3`). Local builds fall back to the Cargo.toml version.
//! Code reads the result with `env!("PORTGUARD_VERSION")`.

fn main() {
    println!("cargo:rerun-if-env-changed=PORTGUARD_VERSION");
    let version = std::env::var("PORTGUARD_VERSION")
        .ok()
        .map(|v| v.trim().trim_start_matches('v').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap());
    println!("cargo:rustc-env=PORTGUARD_VERSION={version}");
}
