//! Weak-links the Apple frameworks behind on-device AI suggestions, so one
//! binary starts on every supported macOS and uses Apple Foundation Models
//! only where the system has them (checked at runtime before any call).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if os == "macos" && arch == "aarch64" && std::env::var_os("CARGO_FEATURE_APPLE_FM").is_some() {
        for framework in ["FoundationModels", "Vision", "CoreSpotlight"] {
            println!("cargo:rustc-link-arg-bins=-Wl,-weak_framework,{framework}");
        }
    }
}
