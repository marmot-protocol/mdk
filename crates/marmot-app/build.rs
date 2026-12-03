//! Publishes which test-facing features this build of marmot-app enables.
//!
//! The integration tests live in the separate `marmot-app-tests` package, whose
//! own `cfg(feature = ...)` would ignore features turned on for this library
//! elsewhere in the build (for example `--features wn-cli/test-policy-overrides`).
//! Its build script reads these values (`DEP_MARMOT_APP_FEATURES_*`) and gates
//! on `cfg(marmot_app_feature = "...")` instead, so the tests always match the
//! library they link.

const FEATURES: [&str; 3] = [
    "test-policy-overrides",
    "otlp-export",
    "product-analytics-export",
];

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    for feature in FEATURES {
        let key = feature.to_ascii_uppercase().replace('-', "_");
        if std::env::var_os(format!("CARGO_FEATURE_{key}")).is_some() {
            println!("cargo::metadata={key}=1");
        }
    }
}
